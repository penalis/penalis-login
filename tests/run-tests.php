<?php
/**
 * Standalone PHP unit tests for Penalis Login security primitives.
 *
 * Run via: `php tests/run-tests.php`
 *
 * @package PenalisLogin
 */

declare(strict_types=1);

define( 'ABSPATH', __DIR__ . '/../' );

$GLOBALS['penalis_login_test_options']    = [];
$GLOBALS['penalis_login_test_transients'] = [];
$GLOBALS['penalis_login_test_cache']      = [];
$GLOBALS['penalis_login_test_ext_cache']  = false;
$GLOBALS['penalis_login_test_filters']    = [];
$GLOBALS['penalis_login_test_actions']    = [];

if ( ! function_exists( 'get_option' ) ) {
	function get_option( string $option, mixed $default = false ): mixed {
		return array_key_exists( $option, $GLOBALS['penalis_login_test_options'] )
			? $GLOBALS['penalis_login_test_options'][ $option ]
			: $default;
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( string $option, mixed $value, mixed $autoload = null ): bool {
		$GLOBALS['penalis_login_test_options'][ $option ] = $value;
		return true;
	}
}

if ( ! function_exists( 'get_transient' ) ) {
	function get_transient( string $transient ): mixed {
		return array_key_exists( $transient, $GLOBALS['penalis_login_test_transients'] )
			? $GLOBALS['penalis_login_test_transients'][ $transient ]
			: false;
	}
}

if ( ! function_exists( 'set_transient' ) ) {
	function set_transient( string $transient, mixed $value, int $expiration = 0 ): bool {
		$GLOBALS['penalis_login_test_transients'][ $transient ] = $value;
		return true;
	}
}

if ( ! function_exists( 'wp_using_ext_object_cache' ) ) {
	function wp_using_ext_object_cache(): bool {
		return ! empty( $GLOBALS['penalis_login_test_ext_cache'] );
	}
}

if ( ! function_exists( 'wp_cache_get' ) ) {
	function wp_cache_get( string $key, string $group = '' ): mixed {
		$bucket = $group . ':' . $key;
		return array_key_exists( $bucket, $GLOBALS['penalis_login_test_cache'] )
			? $GLOBALS['penalis_login_test_cache'][ $bucket ]
			: false;
	}
}

if ( ! function_exists( 'wp_cache_add' ) ) {
	function wp_cache_add( string $key, mixed $data, string $group = '', int $expire = 0 ): bool {
		$bucket = $group . ':' . $key;
		if ( array_key_exists( $bucket, $GLOBALS['penalis_login_test_cache'] ) ) {
			return false;
		}
		$GLOBALS['penalis_login_test_cache'][ $bucket ] = $data;
		return true;
	}
}

if ( ! function_exists( 'wp_cache_incr' ) ) {
	function wp_cache_incr( string $key, int $offset = 1, string $group = '' ): int|false {
		$bucket = $group . ':' . $key;
		if ( ! array_key_exists( $bucket, $GLOBALS['penalis_login_test_cache'] ) ) {
			return false;
		}
		$GLOBALS['penalis_login_test_cache'][ $bucket ] = (int) $GLOBALS['penalis_login_test_cache'][ $bucket ] + $offset;
		return $GLOBALS['penalis_login_test_cache'][ $bucket ];
	}
}

if ( ! function_exists( 'home_url' ) ) {
	function home_url( string $path = '' ): string {
		return 'https://penalis.test' . $path;
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	function wp_parse_url( string $url, int $component = -1 ): mixed {
		return parse_url( $url, $component );
	}
}

if ( ! function_exists( 'sanitize_title' ) ) {
	function sanitize_title( string $title ): string {
		$slug = strtolower( trim( $title ) );
		return (string) preg_replace( '/[^a-z0-9\-]/', '', $slug );
	}
}

if ( ! function_exists( '__return_false' ) ) {
	function __return_false(): bool {
		return false;
	}
}

if ( ! function_exists( 'add_action' ) ) {
	function add_action( string $hook, callable $callback, int $priority = 10, int $args = 1 ): void {
		$GLOBALS['penalis_login_test_actions'][ $hook ][ $priority ][] = $callback;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( string $hook, callable $callback, int $priority = 10, int $args = 1 ): void {
		$GLOBALS['penalis_login_test_filters'][ $hook ][ $priority ][] = $callback;
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	function apply_filters( string $hook, mixed $value, mixed ...$args ): mixed {
		if ( empty( $GLOBALS['penalis_login_test_filters'][ $hook ] ) ) {
			return $value;
		}
		ksort( $GLOBALS['penalis_login_test_filters'][ $hook ] );
		foreach ( $GLOBALS['penalis_login_test_filters'][ $hook ] as $callbacks ) {
			foreach ( $callbacks as $cb ) {
				$value = $cb( $value, ...$args );
			}
		}
		return $value;
	}
}

if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		/** @var string[] */
		public array $roles;

		/**
		 * @param string[] $roles Assigned roles.
		 */
		public function __construct( array $roles = [] ) {
			$this->roles = $roles;
		}
	}
}

if ( ! class_exists( 'WP_REST_Request' ) ) {
	class WP_REST_Request {
		/** @var array<string,string> */
		private array $headers;

		/**
		 * @param array<string,string> $headers Normalized header map.
		 */
		public function __construct( array $headers = [] ) {
			$this->headers = $headers;
		}

		public function get_header( string $key ): string {
			$key = strtolower( $key );
			return $this->headers[ $key ] ?? '';
		}
	}
}

if ( ! class_exists( 'WP_REST_Response' ) ) {
	class WP_REST_Response {
		/** @var array<string,string> */
		public array $headers = [];

		public function __construct( public mixed $data = null, public int $status = 200 ) {}

		public function header( string $key, string $value ): void {
			$this->headers[ $key ] = $value;
		}
	}
}

if ( ! class_exists( 'Penalis_Login_Test_WPDB' ) ) {
	class Penalis_Login_Test_WPDB {
		public string $prefix = 'wpec_';

		public function prepare( string $query, mixed ...$args ): string {
			return $query;
		}

		public function get_var( string $query ): string {
			if ( str_contains( $query, 'GET_LOCK' ) || str_contains( $query, 'RELEASE_LOCK' ) ) {
				return '1';
			}

			return '0';
		}

		public function insert( string $table, array $data, array $format = [] ): int {
			return 1;
		}
	}
}

$GLOBALS['wpdb'] = new Penalis_Login_Test_WPDB();

require_once __DIR__ . '/../src/Helpers.php';
require_once __DIR__ . '/../src/ClientIpResolver.php';
require_once __DIR__ . '/../src/Database/Schema.php';
require_once __DIR__ . '/../src/Database/ActivityRepository.php';
require_once __DIR__ . '/../src/ActivityLogger.php';
require_once __DIR__ . '/../src/LoginAttemptLimiter.php';
require_once __DIR__ . '/../src/Api/LoginSlugEndpoint.php';
require_once __DIR__ . '/../src/SecurityHandler.php';

use PenalisLogin\ActivityLogger;
use PenalisLogin\Api\LoginSlugEndpoint;
use PenalisLogin\ClientIpResolver;
use PenalisLogin\Database\ActivityRepository;
use PenalisLogin\Helpers;
use PenalisLogin\LoginAttemptLimiter;
use PenalisLogin\SecurityHandler;

$passed = 0;
$failed = 0;

function assert_true( bool $condition, string $message ): void {
	global $passed, $failed;
	if ( $condition ) {
		++$passed;
	} else {
		++$failed;
		fwrite( STDERR, "FAIL: {$message}\n" );
	}
}

function assert_same( mixed $expected, mixed $actual, string $message ): void {
	if ( $expected === $actual ) {
		assert_true( true, $message );
		return;
	}

	assert_true(
		false,
		sprintf( '%s (expected %s, got %s)', $message, var_export( $expected, true ), var_export( $actual, true ) )
	);
}

// 1. ClientIpResolver: REMOTE_ADDR fallback and XFF right-to-left traversal.
$_SERVER = [];
$GLOBALS['penalis_login_test_options'][ Helpers::OPTION_KEY ] = [
	'login_slug'       => 'sandikala',
	'nginx_auth_token' => 'secret-token-123',
	'protection'       => [
		'trusted_proxies_enabled' => false,
		'trusted_proxies'         => '',
		'max_attempts'            => 3,
		'window_minutes'          => 10,
		'lockout_minutes'         => 15,
	],
];

$_SERVER['REMOTE_ADDR']          = '203.0.113.50';
$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.9';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.9';

$resolver = new ClientIpResolver( new Helpers() );
assert_same( '203.0.113.50', $resolver->resolveForSecurity(), 'Ignores proxy headers when trusted proxies are disabled' );
assert_same( '203.0.113.50', $resolver->resolveForLogging(), 'resolveForLogging ignores spoofed headers when trusted proxies are disabled' );

// Untrusted REMOTE_ADDR with trusted proxies enabled must still ignore proxy headers.
$GLOBALS['penalis_login_test_options'][ Helpers::OPTION_KEY ]['protection'] = [
	'trusted_proxies_enabled' => true,
	'trusted_proxies'         => "127.0.0.1\n10.0.0.0/8\n173.245.48.0/20",
	'max_attempts'            => 3,
	'window_minutes'          => 10,
	'lockout_minutes'         => 15,
];
$resolver = new ClientIpResolver( new Helpers() );
assert_same( '203.0.113.50', $resolver->resolveForSecurity(), 'Untrusted peer cannot spoof CF-Connecting-IP or X-Forwarded-For' );

// Trusted proxy walking X-Forwarded-For right-to-left resists leftmost attacker spoofing.
$_SERVER = [
	'REMOTE_ADDR'          => '127.0.0.1',
	'HTTP_X_FORWARDED_FOR' => '1.2.3.4, 198.51.100.44, 10.0.0.5',
];
assert_same( '198.51.100.44', $resolver->resolveForSecurity(), 'Walks X-Forwarded-For right-to-left skipping trusted hops' );
assert_same( '198.51.100.44', $resolver->resolveForLogging(), 'resolveForLogging uses trusted right-to-left IP resolution' );

// Trusted CIDR peer honors CF-Connecting-IP when present.
$_SERVER = [
	'REMOTE_ADDR'           => '173.245.48.42',
	'HTTP_CF_CONNECTING_IP' => '198.51.100.9',
	'HTTP_X_FORWARDED_FOR'  => '1.2.3.4, 192.0.2.1',
];
assert_same( '198.51.100.9', $resolver->resolveForSecurity(), 'Trusted Cloudflare peer resolves single CF-Connecting-IP' );

// 2. LoginSlugEndpoint returns Cache-Control: no-store, private on both 200 and 403.
$endpoint = new LoginSlugEndpoint( new Helpers() );
$resp_403 = $endpoint->handle(
	new WP_REST_Request(
		[
			'x_penalis_auth_token' => 'wrong',
			'x_original_uri'       => '/sandikala/',
		]
	)
);
assert_same( 403, $resp_403->status, 'Invalid Nginx auth token returns 403' );
assert_same( 'no-store, private', $resp_403->headers['Cache-Control'] ?? '', '403 endpoint response sets Cache-Control: no-store, private' );

$resp_200 = $endpoint->handle(
	new WP_REST_Request(
		[
			'x_penalis_auth_token' => 'secret-token-123',
			'x_original_uri'       => '/sandikala/',
		]
	)
);
assert_same( 200, $resp_200->status, 'Matching slug and token returns 200' );
assert_same( 'no-store, private', $resp_200->headers['Cache-Control'] ?? '', '200 endpoint response sets Cache-Control: no-store, private' );

// 3. LoginAttemptLimiter atomic burst counter triggers lockout even when DB log count returns 0.
$_SERVER = [ 'REMOTE_ADDR' => '198.51.100.88' ];
$helpers = new Helpers();
$repo    = new ActivityRepository();
$ip_res  = new ClientIpResolver( $helpers );
$logger  = new ActivityLogger( $repo, $ip_res, $helpers );
$limiter = new LoginAttemptLimiter( $helpers, $repo, $logger, $ip_res );

assert_true( ! $limiter->isIpLockedOut( '198.51.100.88' ), 'Fresh IP is not locked out' );
$limiter->onLoginFailed( 'tester' );
$limiter->onLoginFailed( 'tester' );
assert_true( ! $limiter->isIpLockedOut( '198.51.100.88' ), 'Below max_attempts does not lock out' );
$limiter->onLoginFailed( 'tester' );
assert_true( $limiter->isIpLockedOut( '198.51.100.88' ), 'Atomic burst counter locks out IP at max_attempts even if DB count is 0' );
assert_true( $limiter->isUserLockedOut( 'tester' ), 'Atomic burst counter locks out username at max_attempts' );

// Object-cache mode burst test.
$GLOBALS['penalis_login_test_ext_cache'] = true;
$_SERVER = [ 'REMOTE_ADDR' => '198.51.100.99' ];
$limiter->onLoginFailed( 'redis_tester' );
$limiter->onLoginFailed( 'redis_tester' );
assert_true( ! $limiter->isIpLockedOut( '198.51.100.99' ), 'Redis burst counter waits until threshold' );
$limiter->onLoginFailed( 'redis_tester' );
assert_true( $limiter->isIpLockedOut( '198.51.100.99' ), 'Redis atomic burst counter locks out at max_attempts' );
$GLOBALS['penalis_login_test_ext_cache'] = false;

// 4. SecurityHandler registers XML-RPC and Application Passwords disablement filters.
$GLOBALS['penalis_login_test_filters'] = [];
$security = new SecurityHandler( $helpers );
$security->register();
assert_true( isset( $GLOBALS['penalis_login_test_filters']['xmlrpc_enabled'][99] ), 'Registers xmlrpc_enabled filter' );
assert_true( isset( $GLOBALS['penalis_login_test_filters']['xmlrpc_methods'][99] ), 'Registers xmlrpc_methods filter' );
assert_true( isset( $GLOBALS['penalis_login_test_filters']['wp_is_application_passwords_available'][99] ), 'Registers wp_is_application_passwords_available filter' );
$methods_cb = $GLOBALS['penalis_login_test_filters']['xmlrpc_methods'][99][0];
assert_same( [], $methods_cb(), 'xmlrpc_methods filter returns empty array' );

// 5. Helpers::getDashboardUrl() and Helpers::canAccessWpAdmin() honor cross-plugin contracts.
$GLOBALS['penalis_login_test_filters'] = [];
assert_same( 'https://penalis.test/dashboard/', Helpers::getDashboardUrl(), 'Default dashboard URL falls back to /dashboard/' );

add_filter(
	'penalis_login_dashboard_url',
	static fn( string $url ): string => 'https://penalis.test/studio/'
);
assert_same( 'https://penalis.test/studio/', Helpers::getDashboardUrl(), 'penalis_login_dashboard_url filter overrides destination' );

$GLOBALS['penalis_login_test_filters'] = [];
add_filter(
	'penalis_login_dashboard_url',
	static fn( string $url ): string => '   '
);
assert_same( 'https://penalis.test/dashboard/', Helpers::getDashboardUrl(), 'Empty filtered dashboard URL falls back safely to default' );

$GLOBALS['penalis_login_test_filters'] = [];
assert_true( Helpers::canAccessWpAdmin( new \WP_User( [ 'administrator' ] ) ), 'Administrators can access wp-admin' );
assert_true( Helpers::canAccessWpAdmin( new \WP_User( [ 'editor' ] ) ), 'Editors can access wp-admin' );
assert_true( Helpers::canAccessWpAdmin( new \WP_User( [ 'author' ] ) ), 'Authors can access wp-admin' );
assert_true( ! Helpers::canAccessWpAdmin( new \WP_User( [ 'penalis_writer' ] ) ), 'penalis_writer role cannot access wp-admin by default' );
assert_true( ! Helpers::canAccessWpAdmin( new \WP_User( [ 'subscriber' ] ) ), 'Subscribers cannot access wp-admin by default' );

add_filter(
	'penalis_login_wp_admin_roles',
	static fn( array $roles ): array => [ 'administrator', 'custom_moderator' ]
);
assert_true( Helpers::canAccessWpAdmin( new \WP_User( [ 'custom_moderator' ] ) ), 'penalis_login_wp_admin_roles filter extends allowed roles' );
assert_true( ! Helpers::canAccessWpAdmin( new \WP_User( [ 'editor' ] ) ), 'penalis_login_wp_admin_roles filter restricts roles when replaced' );

echo sprintf( "Penalis Login tests: %d passed, %d failed\n", $passed, $failed );
exit( $failed > 0 ? 1 : 0 );
