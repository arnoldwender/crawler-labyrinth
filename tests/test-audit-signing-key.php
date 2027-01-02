<?php
/**
 * Isolated subprocess test for WM_AUDIT_SIGNING_KEY and deterministic 16-hex kid (P3-06).
 *
 * @package crawler-labyrinth
 */

declare(strict_types=1);

$repo_root = dirname( __DIR__ );

function wm_run_key_probe( string $repo_root, string $defines_php ): array {
	$script = $defines_php
		. "define('ABSPATH', " . var_export( $repo_root . '/', true ) . ");\n"
		. 'if (!function_exists(\'wp_salt\')) { function wp_salt(string $s = \'auth\'): string { return \'test-auth-salt-legacy\'; } }' . "\n"
		. '$GLOBALS[\'mock_opts\'] = [\'crawler_labyrinth_hmac_secret\' => str_repeat(\'ab\', 32)];
if (!function_exists(\'get_option\')) { function get_option($k, $d = \'\') { return $GLOBALS[\'mock_opts\'][$k] ?? $d; } }
if (!function_exists(\'update_option\')) { function update_option($k, $v, $a = true) { $GLOBALS[\'mock_opts\'][$k] = $v; return true; } }
if (!function_exists(\'add_option\')) { function add_option($k, $v, $d = \'\', $a = true) { $GLOBALS[\'mock_opts\'][$k] = $v; return true; } }
'
		. "require_once " . var_export( $repo_root . '/' . 'includes/Security/TokenSigner.php', true ) . ";\n"
		. '$kid = \CrawlerLabyrinth\Security\TokenSigner::key_id();' . "\n"
		. '$kid2 = \CrawlerLabyrinth\Security\TokenSigner::key_id();' . "\n"
		. 'echo json_encode([\'source\' => \CrawlerLabyrinth\Security\TokenSigner::signing_key_source(), \'kid\' => $kid, \'deterministic\' => ($kid === $kid2)]);' . "\n";

	$cmd = escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $script );
	$out = [];
	$rc  = 0;
	exec( $cmd, $out, $rc );
	if ( 0 !== $rc || [] === $out ) {
		throw new RuntimeException( 'Subprocess failed with rc=' . $rc );
	}
	$data = json_decode( end( $out ), true );
	if ( ! is_array( $data ) ) {
		throw new RuntimeException( 'Invalid JSON output: ' . end( $out ) );
	}
	return $data;
}

$assertions = [];
$check = static function ( string $label, bool $ok ) use ( &$assertions ): void {
	$assertions[] = [ $label, $ok ];
	echo ( $ok ? '[PASS] ' : '[FAIL] ' ) . $label . "\n";
};

$default = wm_run_key_probe( $repo_root, "define('AUTH_KEY', 'test-legacy-auth-key-2026');\n" );
$placeholder = wm_run_key_probe( $repo_root, "define('AUTH_KEY', 'test-legacy-auth-key-2026');\ndefine('WM_AUDIT_SIGNING_KEY', 'put your unique phrase here');\n" );
$dedicated = wm_run_key_probe( $repo_root, "define('AUTH_KEY', 'test-legacy-auth-key-2026');\ndefine('WM_AUDIT_SIGNING_KEY', 'wm-dedicated-key-20270102-strong-random-value');\n" );

$check( 'default key_source preserved (database)', 'database' === ( $default['source'] ?? '' ) );
$check( 'placeholder WM_AUDIT_SIGNING_KEY rejected', 'database' === ( $placeholder['source'] ?? '' ) );
$check( 'dedicated WM_AUDIT_SIGNING_KEY activates wp-config-dedicated', 'wp-config-dedicated' === ( $dedicated['source'] ?? '' ) );
$check( 'default kid is deterministic 16-hex', 1 === preg_match( '/^[0-9a-f]{16}$/', (string) ( $default['kid'] ?? '' ) ) && true === ( $default['deterministic'] ?? false ) );
$check( 'dedicated kid is deterministic 16-hex and distinct from legacy', 1 === preg_match( '/^[0-9a-f]{16}$/', (string) ( $dedicated['kid'] ?? '' ) ) && true === ( $dedicated['deterministic'] ?? false ) && $dedicated['kid'] !== $default['kid'] );

$failed = count( array_filter( $assertions, static fn( array $a ): bool => ! $a[1] ) );
$passed = count( $assertions ) - $failed;
echo "AUDIT KEY SUBPROCESS TESTS: {$passed} PASSED | {$failed} FAILED\n";
exit( 0 === $failed ? 0 : 1 );
