<?php
/**
 * Unit-style checks of helpers (run: wp eval-file unit-checks.php). Prints one line per check and a total.
 */
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Score;
use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Admin\Export;
use NalO\SentinelWatch\Admin\Diff;

$results = array();
$check   = function ( string $name, bool $ok, string $info = '' ) use ( &$results ) {
	$results[] = $ok;
	echo ( $ok ? 'PASS ' : 'FAIL ' ) . $name . ( $info ? " — $info" : '' ) . "\n";
};

// Redactor.
$cfg = "define( 'DB_PASSWORD', 'hunter2-secret' );\ndefine('AUTH_KEY','k3y-value');\ndefine( \"NONCE_SALT\", \"salt-value\" );\ndefine( 'DB_NAME', 'wordpress' );";
$red = Redactor::redact( $cfg );
$check( 'Redactor hides DB_PASSWORD, AUTH_KEY, NONCE_SALT', ! str_contains( $red, 'hunter2' ) && ! str_contains( $red, 'k3y-value' ) && ! str_contains( $red, 'salt-value' ) && substr_count( $red, '[VERBORGEN]' ) === 3 );
$check( 'Redactor keeps non-secret DB_NAME', str_contains( $red, "'wordpress'" ) );
$check( 'Redactor is idempotent', Redactor::redact( $red ) === $red );

// Score.
$check( 'Score 100 without findings', 100 === Score::calculate( array() ) );
$check( 'Score weights 25/10/4/1', 60 === Score::calculate( array( 'high' => 3, 'medium' => 2, 'low' => 2 ) ), (string) Score::calculate( array( 'high' => 3, 'medium' => 2, 'low' => 2 ) ) );
$check( 'Score capped at 49 with open critical', 49 === Score::calculate( array( 'critical' => 1 ) ) );
$check( 'Score never below 0', 0 === Score::calculate( array( 'critical' => 9 ) ) );
$check( 'Score bands', 'good' === Score::band( 80 ) && 'warning' === Score::band( 79 ) && 'warning' === Score::band( 50 ) && 'critical' === Score::band( 49 ) );

// CSV injection guard.
$bad = array( '=cmd()', '+1', '-1', '@SUM(1)', "\tx", '|x', '%x' );
$ok  = true;
foreach ( $bad as $v ) {
	$ok = $ok && str_starts_with( Export::cell( $v ), "'" );
}
$check( 'CSV cells starting with = + - @ tab | % are neutralised', $ok );
$check( 'Normal CSV cell unchanged', 'wp-config.php' === Export::cell( 'wp-config.php' ) );

// Settings sanitising.
$s = Settings::sanitize( array( 'scan_frequency' => 'hourly<script>', 'email_recipient' => 'not-an-email', 'excluded_paths' => "../etc\nwp-content/cache\n/abs/path\n", 'max_file_size_mb' => '99999', 'retention_days' => '-5' ) );
$check( 'Unknown frequency falls back to daily', 'daily' === $s['scan_frequency'] );
$check( 'Invalid e-mail is dropped', '' === $s['email_recipient'] );
$check( 'Path traversal in exclusions rejected', ! in_array( '../etc', $s['excluded_paths'], true ) && ! preg_grep( '/\.\./', $s['excluded_paths'] ), implode( ',', $s['excluded_paths'] ) );
$check( 'Numeric limits clamped', 512 === $s['max_file_size_mb'] && 7 === $s['retention_days'] );

// Diff.
$ops = Diff::lines( "a\nb\nc", "a\nB\nc\nd" );
$sum = Diff::summary( $ops );
$check( 'Diff summary', 1 === $sum['changed'] && 1 === $sum['added'] && 0 === $sum['removed'], wp_json_encode( $sum ) );

// v0.2: generated-name heuristic and inert PHP files.
$sntw_names = is_readable( '/tmp/real-site-library-names.txt' ) ? array_filter( array_map( 'trim', file( '/tmp/real-site-library-names.txt' ) ) ) : array();
$sntw_hits  = array_filter( $sntw_names, static fn( $n ) => \NalO\SentinelWatch\Scanners\File_Scanner::looks_random( pathinfo( $n, PATHINFO_FILENAME ) ) );
$check( 'Library file names from the real site are not called random', count( $sntw_names ) > 100 && ! $sntw_hits, count( $sntw_names ) . ' names, flagged: ' . implode( ' ', $sntw_hits ) );
$sntw_rand = array_filter( array( '.k3jd8x2q.appconfig', 'a8sd7f6g', 'x7k2m9q1', 'qw8e7r6t' ), static fn( $n ) => \NalO\SentinelWatch\Scanners\File_Scanner::looks_random( $n ) );
$check( 'Generated names are recognised', 4 === count( $sntw_rand ) );
$sntw_inert = array(
	\NalO\SentinelWatch\Scanners\File_Scanner::is_inert_php( "<?php\n// Silence is golden.\n" ),
	\NalO\SentinelWatch\Scanners\File_Scanner::is_inert_php( "<?php header('HTTP/1.0 403 Forbidden'); die('Silence');" ),
	! \NalO\SentinelWatch\Scanners\File_Scanner::is_inert_php( "<?php eval(\$_GET['a']);" ),
	! \NalO\SentinelWatch\Scanners\File_Scanner::is_inert_php( "<?php include 'a.php';" ),
);
$check( 'Silence files are inert, code is not', ! in_array( false, $sntw_inert, true ) );

$total = count( $results );
$pass  = count( array_filter( $results ) );
echo "$pass/$total unit checks passed\n";
