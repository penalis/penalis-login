<?php
/**
 * Login attempt rate limiter.
 *
 * Tracks failed login attempts per IP address and per username.
 * When the configured threshold is exceeded within the time window,
 * the request is blocked and a lockout transient is set.
 *
 * This class is only active when the "Login Attempt Limiter" feature
 * is enabled in the Protection settings tab.
 *
 * @package PenalisLogin
 */

declare(strict_types=1);

namespace PenalisLogin;

use PenalisLogin\Database\ActivityRepository;

/**
 * Class LoginAttemptLimiter
 *
 * Hooks into the WordPress authentication pipeline to enforce rate limits.
 */
final class LoginAttemptLimiter {

	// -------------------------------------------------------------------------
	// Option / transient key prefixes
	// -------------------------------------------------------------------------

	/** Transient key prefix for IP-based lockouts. */
	private const LOCKOUT_IP_PREFIX = 'penalis_lockout_ip_';

	/** Transient key prefix for username-based lockouts. */
	private const LOCKOUT_USER_PREFIX = 'penalis_lockout_user_';

	/**
	 * Constructor.
	 *
	 * @param Helpers            $helpers    Shared helper utilities.
	 * @param ActivityRepository $repository Activity log repository.
	 * @param ActivityLogger     $logger     Activity logger (for blocked events).
	 * @param ClientIpResolver   $ipResolver Client IP resolver.
	 */
	public function __construct(
		private readonly Helpers $helpers,
		private readonly ActivityRepository $repository,
		private readonly ActivityLogger $logger,
		private readonly ClientIpResolver $ipResolver
	) {}

	// -------------------------------------------------------------------------
	// Registration
	// -------------------------------------------------------------------------

	/**
	 * Registers all WordPress hooks managed by this class.
	 *
	 * @return void
	 */
	public function register(): void {
		// Block locked-out IPs at the page level — before the login form
		// is rendered. This prevents the form from appearing at all when
		// an IP is locked out, rather than just showing an error on submit.
		add_action( 'init', [ $this, 'blockLockedOutRequest' ], 5 );

		// Also hook into the authenticate filter as a second layer of defence
		// (catches programmatic auth calls that bypass the login page).
		add_filter( 'authenticate', [ $this, 'checkLockout' ], 1, 3 );

		// Record failures and set lockout transients after WP processes auth.
		add_action( 'wp_login_failed', [ $this, 'onLoginFailed' ], 20, 1 );
	}

	// -------------------------------------------------------------------------
	// Hook callbacks
	// -------------------------------------------------------------------------

	/**
	 * Blocks the login page entirely for locked-out IPs.
	 *
	 * Runs on 'init' at priority 5 — before the login form is rendered.
	 * Detects the login page by matching the REQUEST_URI against the
	 * configured slug directly, without relying on query vars (which are
	 * not yet populated at init time). The request path is normalized
	 * relative to home_url() so subdirectory installs are handled.
	 *
	 * @return void
	 */
	public function blockLockedOutRequest(): void {
		if ( ! $this->isLoginPageUri() ) {
			return;
		}

		// Anti-lockout: never block logged-in administrators.
		if ( $this->helpers->isLoggedInAdmin() ) {
			return;
		}

		$ip = $this->ipResolver->resolveForSecurity();

		if ( ! $this->isIpLockedOut( $ip ) ) {
			return;
		}

		// Log the blocked attempt before terminating the request.
		// We read the username from POST if available — the form was submitted
		// but we are intercepting it before WordPress processes it.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$username = isset( $_POST['log'] ) ? sanitize_user( wp_unslash( $_POST['log'] ) ) : '';
		$this->logger->logBlocked( $username, $ip );

		status_header( 429 );
		nocache_headers();

		wp_die(
			esc_html( $this->getLockoutMessage() ),
			esc_html__( 'Too Many Requests', 'penalis-login' ),
			[ 'response' => 429 ]
		);
	}

	/**
	 * Returns whether the current REQUEST_URI matches the login page.
	 *
	 * Checks both the custom slug (from settings) and the native wp-login.php.
	 * Does NOT use get_query_var() because query vars are not populated yet
	 * at init time.
	 *
	 * @return bool
	 */
	private function isLoginPageUri(): bool {
		// Native wp-login.php — already handled by Helpers.
		if ( $this->helpers->isWpLoginRequest() ) {
			return true;
		}

		return $this->helpers->isCustomLoginSlugRequest();
	}

	// phpcs:disable Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WordPress authenticate filter signature.
	/**
	 * Checks whether the current IP or username is locked out.
	 *
	 * Hooked to 'authenticate' at priority 1. Acts as a second layer of
	 * defence for programmatic auth calls that bypass the login page.
	 *
	 * @param  \WP_User|\WP_Error|null $user     Current auth result.
	 * @param  string                  $username Submitted username.
	 * @param  string                  $password Submitted password (unused).
	 * @return \WP_User|\WP_Error|null
	 */
	public function checkLockout(
		\WP_User|\WP_Error|null $user,
		string $username,
		string $password
	): \WP_User|\WP_Error|null {
		// phpcs:enable Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed
		$ip = $this->ipResolver->resolveForSecurity();

		// Fast path: check transient lockout only.
		//
		// We intentionally do NOT fall back to a DB count here. The transient
		// is the authoritative lockout signal — it is set by onLoginFailed()
		// once the threshold is reached. If no transient exists, the threshold
		// has not been reached yet on a previous request, so this request
		// should be allowed through normally.
		//
		// The DB-count fallback that existed previously was a workaround for
		// a race condition that no longer exists: onLoginFailed() now counts
		// from the DB (which already includes the current failure recorded by
		// ActivityLogger at priority 10) and sets the transient immediately.
		// The next request will find the transient and be blocked.
		if ( $this->isIpLockedOut( $ip ) ) {
			$this->logger->logBlocked( $username, $ip );
			return new \WP_Error( 'penalis_ip_locked', $this->getLockoutMessage() );
		}

		if ( '' !== $username && $this->isUserLockedOut( $username ) ) {
			$this->logger->logBlocked( $username, $ip );
			return new \WP_Error( 'penalis_user_locked', $this->getLockoutMessage() );
		}

		return $user;
	}

	/**
	 * Fires after a failed login attempt.
	 *
	 * Counts recent failures and sets a lockout transient if the threshold
	 * has been reached.
	 *
	 * @param  string $username The username that failed.
	 * @return void
	 */
	public function onLoginFailed( string $username ): void {
		$ip          = $this->ipResolver->resolveForSecurity();
		$settings    = $this->helpers->getProtectionSettings();
		$max         = (int) $settings['max_attempts'];
		$window      = max( 1, (int) $settings['window_minutes'] * 60 );
		$lockout_dur = (int) $settings['lockout_minutes'] * 60;

		// Count failures in the window from both the activity log and an atomic
		// fixed-window burst counter so concurrent requests cannot race past $max.
		$ip_atomic   = $this->incrementFailureCounter( 'ip_' . md5( $ip ), $window );
		$ip_failures = max( $this->repository->countRecentFailures( $ip, $window ), $ip_atomic );

		$user_failures = 0;
		if ( '' !== $username ) {
			$user_atomic   = $this->incrementFailureCounter( 'user_' . md5( strtolower( $username ) ), $window );
			$user_failures = max( $this->repository->countRecentFailuresByUsername( $username, $window ), $user_atomic );
		}

		// Set IP lockout if threshold reached.
		if ( $ip_failures >= $max ) {
			set_transient(
				self::LOCKOUT_IP_PREFIX . md5( $ip ),
				time(),
				$lockout_dur
			);
		}

		// Set username lockout if threshold reached.
		if ( '' !== $username && $user_failures >= $max ) {
			set_transient(
				self::LOCKOUT_USER_PREFIX . md5( $username ),
				time(),
				$lockout_dur
			);
		}
	}

	/**
	 * Atomically increment a fixed-window failure burst counter.
	 *
	 * @param  string $bucket_id Scoped bucket identifier.
	 * @param  int    $window    Window duration in seconds.
	 * @return int Current count in this window.
	 */
	private function incrementFailureCounter( string $bucket_id, int $window ): int {
		$window = max( 1, $window );

		if (
			function_exists( 'wp_using_ext_object_cache' )
			&& wp_using_ext_object_cache()
			&& function_exists( 'wp_cache_add' )
			&& function_exists( 'wp_cache_incr' )
		) {
			$cache_key = 'penalis_login_fail_' . $bucket_id . '_' . intdiv( time(), $window );
			wp_cache_add( $cache_key, 0, 'penalis_login_rl', $window + 1 );

			return (int) wp_cache_incr( $cache_key, 1, 'penalis_login_rl' );
		}

		global $wpdb;

		$transient_key = 'penalis_login_fail_' . $bucket_id;
		$can_lock      = is_object( $wpdb ) && method_exists( $wpdb, 'get_var' ) && method_exists( $wpdb, 'prepare' );
		$lock_name     = substr( 'penalis_login_rl_' . $bucket_id, 0, 64 );
		$acquired      = false;

		if ( $can_lock ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			$acquired = '1' === (string) $wpdb->get_var(
				$wpdb->prepare( 'SELECT GET_LOCK( %s, %d )', $lock_name, 2 )
			);
		}

		try {
			$now = time();
			$row = get_transient( $transient_key );

			if ( ! is_array( $row ) || ! isset( $row['count'], $row['until'] ) || (int) $row['until'] <= $now ) {
				$row = [
					'count' => 0,
					'until' => $now + $window,
				];
			}

			$row['count'] = (int) $row['count'] + 1;
			set_transient( $transient_key, $row, max( 1, (int) $row['until'] - $now ) );

			return (int) $row['count'];
		} finally {
			if ( $acquired ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK( %s )', $lock_name ) );
			}
		}
	}

	// -------------------------------------------------------------------------
	// Lockout checks
	// -------------------------------------------------------------------------

	/**
	 * Returns whether the given IP address is currently locked out.
	 *
	 * @param  string $ip The IP address to check.
	 * @return bool
	 */
	public function isIpLockedOut( string $ip ): bool {
		return false !== get_transient( self::LOCKOUT_IP_PREFIX . md5( $ip ) );
	}

	/**
	 * Returns whether the given username is currently locked out.
	 *
	 * @param  string $username The username to check.
	 * @return bool
	 */
	public function isUserLockedOut( string $username ): bool {
		return false !== get_transient( self::LOCKOUT_USER_PREFIX . md5( $username ) );
	}

	/**
	 * Manually releases the lockout for a given IP address.
	 *
	 * @param  string $ip The IP address to unlock.
	 * @return void
	 */
	public function releaseIpLockout( string $ip ): void {
		delete_transient( self::LOCKOUT_IP_PREFIX . md5( $ip ) );
	}

	// -------------------------------------------------------------------------
	// Private helpers
	// -------------------------------------------------------------------------

	/**
	 * Returns the localized lockout error message.
	 *
	 * @return string
	 */
	private function getLockoutMessage(): string {
		$minutes = (int) $this->helpers->getProtectionSettings()['lockout_minutes'];

		return sprintf(
			/* translators: %d: lockout duration in minutes */
			esc_html__( 'Too many failed login attempts. Please try again in %d minute(s).', 'penalis-login' ),
			$minutes
		);
	}
}
