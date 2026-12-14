<?php
/**
 * Plugin orchestrator / service container.
 *
 * Bootstraps all plugin components and wires them together.
 *
 * @package PenalisLogin
 */

declare(strict_types=1);

namespace PenalisLogin;

use PenalisLogin\Admin\SettingsPage;
use PenalisLogin\Admin\ActivityLogActions;
use PenalisLogin\Admin\DashboardWidget;
use PenalisLogin\Api\LoginSlugEndpoint;
use PenalisLogin\Database\ActivityRepository;
use PenalisLogin\Database\IpRulesRepository;

/**
 * Class Plugin
 *
 * Central service container. Instantiates and registers all plugin
 * components. Call Plugin::getInstance()->boot() once on plugins_loaded.
 */
final class Plugin {

	// -------------------------------------------------------------------------
	// Singleton
	// -------------------------------------------------------------------------

	/**
	 * Singleton plugin instance.
	 *
	 * @var Plugin|null
	 */
	private static ?Plugin $instance = null;

	/**
	 * Whether the plugin has already booted.
	 *
	 * @var bool
	 */
	private bool $booted = false;

	/**
	 * Private constructor to enforce singleton usage.
	 */
	private function __construct() {}

	/**
	 * Returns the singleton plugin instance.
	 *
	 * @return Plugin
	 */
	public static function getInstance(): Plugin {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	// -------------------------------------------------------------------------
	// Services
	// -------------------------------------------------------------------------

	/**
	 * Shared helper utilities.
	 *
	 * @var Helpers|null
	 */
	private ?Helpers $helpers = null;

	/**
	 * Login activity repository.
	 *
	 * @var ActivityRepository
	 */
	private ActivityRepository $activityRepo;

	/**
	 * IP rules repository.
	 *
	 * @var IpRulesRepository
	 */
	private IpRulesRepository $ipRepo;

	/**
	 * Client IP resolver.
	 *
	 * @var ClientIpResolver
	 */
	private ClientIpResolver $ipResolver;

	/**
	 * Scheduled activity log pruner.
	 *
	 * @var ActivityPruner
	 */
	private ActivityPruner $activityPruner;

	/**
	 * Custom login URL rewrite handler.
	 *
	 * @var RewriteHandler
	 */
	private RewriteHandler $rewriteHandler;

	/**
	 * WordPress login URL filter service.
	 *
	 * @var UrlFilter
	 */
	private UrlFilter $urlFilter;

	/**
	 * Login & wp-admin security guard.
	 *
	 * @var SecurityHandler
	 */
	private SecurityHandler $securityHandler;

	/**
	 * Custom login screen branding service.
	 *
	 * @var LoginBranding
	 */
	private LoginBranding $loginBranding;

	/**
	 * Login activity logger.
	 *
	 * @var ActivityLogger
	 */
	private ActivityLogger $activityLogger;

	/**
	 * Brute-force attempt limiter.
	 *
	 * @var LoginAttemptLimiter|null
	 */
	private ?LoginAttemptLimiter $attemptLimiter = null;

	/**
	 * Suspicious login email notifier.
	 *
	 * @var LoginNotifier|null
	 */
	private ?LoginNotifier $loginNotifier = null;

	/**
	 * IP allowlist/blocklist enforcer.
	 *
	 * @var IpAccessControl|null
	 */
	private ?IpAccessControl $ipAccessControl = null;

	/**
	 * Admin settings page controller.
	 *
	 * @var SettingsPage|null
	 */
	private ?SettingsPage $settingsPage = null;

	/**
	 * Nginx auth_request REST endpoint.
	 *
	 * @var LoginSlugEndpoint
	 */
	private LoginSlugEndpoint $loginSlugEndpoint;

	// -------------------------------------------------------------------------
	// Boot
	// -------------------------------------------------------------------------

	/**
	 * Initialises all plugin components.
	 *
	 * @return void
	 */
	public function boot(): void {
		if ( $this->booted ) {
			return;
		}

		$this->booted = true;

		load_plugin_textdomain(
			'penalis-login',
			false,
			dirname( PENALIS_LOGIN_BASENAME ) . '/languages'
		);

		// Shared services — always instantiated.
		$this->helpers      = new Helpers();
		$this->activityRepo = new ActivityRepository();
		$this->ipRepo       = new IpRulesRepository();
		$this->ipResolver   = new ClientIpResolver( $this->helpers );

		// Ensure custom tables exist.
		$this->maybeCreateTables();

		// Activity logger — failed-login records use security IPs because the
		// rate limiter and notifier count those rows for enforcement.
		$this->activityLogger = new ActivityLogger( $this->activityRepo, $this->ipResolver, $this->helpers );
		$this->activityLogger->register();

		// Activity pruner — registers the cron hook callback.
		$this->activityPruner = new ActivityPruner( $this->helpers, $this->activityRepo );
		$this->activityPruner->register();

		// Admin UI — always loaded so the admin can manage settings even when
		// the plugin's main functionality is disabled.
		if ( is_admin() ) {
			$this->settingsPage = new SettingsPage(
				$this->helpers,
				$this->ipRepo,
				$this->activityRepo
			);
			$this->settingsPage->register();

			// Activity log POST action handler.
			$activityLogActions = new ActivityLogActions( $this->activityRepo );
			$activityLogActions->register();

			// WP Dashboard security summary widget (Administrators only).
			$dashboardWidget = new DashboardWidget( $this->activityRepo, $this->ipRepo );
			$dashboardWidget->register();
		}

		// REST endpoint — always registered so Nginx auth_request configs
		// don't break when the plugin is toggled off.
		$this->loginSlugEndpoint = new LoginSlugEndpoint( $this->helpers );
		$this->loginSlugEndpoint->register();

		// Bail out here if the plugin is disabled.
		if ( ! $this->helpers->isPluginEnabled() ) {
			return;
		}

		// Core login URL rewriting.
		$this->rewriteHandler = new RewriteHandler( $this->helpers );
		$this->rewriteHandler->register();

		$this->urlFilter = new UrlFilter( $this->helpers );
		$this->urlFilter->register();

		$this->securityHandler = new SecurityHandler( $this->helpers );
		$this->securityHandler->register();

		// Login screen branding (Site Icon with bundled Penalis SVG fallback).
		$this->loginBranding = new LoginBranding();
		$this->loginBranding->register();

		// Protection features — only active when individually enabled.
		$this->bootProtectionFeatures();
	}

	/**
	 * Boots the optional protection features based on their individual settings.
	 *
	 * @return void
	 */
	private function bootProtectionFeatures(): void {
		$settings = $this->helpers->getSettings();
		$prot     = array_merge(
			Helpers::getDefaultProtectionSettings(),
			$settings['protection'] ?? []
		);

		// Login Attempt Limiter — uses resolveForSecurity() (REMOTE_ADDR only unless trusted proxy configured).
		if ( ! empty( $prot['attempt_limiter_enabled'] ) ) {
			$this->attemptLimiter = new LoginAttemptLimiter(
				$this->helpers,
				$this->activityRepo,
				$this->activityLogger,
				$this->ipResolver
			);
			$this->attemptLimiter->register();
		}

		// Login Notification.
		if ( ! empty( $prot['notify_enabled'] ) ) {
			$this->loginNotifier = new LoginNotifier( $this->helpers, $this->activityRepo, $this->ipResolver );
			$this->loginNotifier->register();
		}

		// IP Access Control — uses resolveForSecurity().
		if ( ! empty( $prot['ip_access_enabled'] ) ) {
			$this->ipAccessControl = new IpAccessControl(
				$this->helpers,
				$this->ipRepo,
				$this->activityLogger,
				$this->ipResolver
			);
			$this->ipAccessControl->register();
		}
	}

	// -------------------------------------------------------------------------
	// Accessors
	// -------------------------------------------------------------------------

	/**
	 * Returns the shared Helpers instance.
	 *
	 * @return Helpers
	 * @throws \LogicException If called before boot().
	 */
	public function getHelpers(): Helpers {
		if ( null === $this->helpers ) {
			throw new \LogicException( 'Plugin::getHelpers() called before boot().' );
		}

		return $this->helpers;
	}

	// -------------------------------------------------------------------------
	// Table creation guard
	// -------------------------------------------------------------------------

	/** Option key that stores the installed DB schema version. */
	private const DB_VERSION_OPTION = 'penalis_login_db_version';

	/** Current schema version — bump this when table structure changes. */
	private const DB_VERSION = '1.3';

	/**
	 * Creates the custom tables if they are missing or the schema version
	 * option is absent (e.g. after a plugin update that added new tables).
	 *
	 * Uses a lightweight option check so dbDelta() is NOT called on every
	 * request — only when the version is missing or outdated.
	 *
	 * @return void
	 */
	private function maybeCreateTables(): void {
		if ( get_option( self::DB_VERSION_OPTION ) === self::DB_VERSION ) {
			return;
		}

		\PenalisLogin\Database\Schema::createTables();
		update_option( self::DB_VERSION_OPTION, self::DB_VERSION, false );
	}
}
