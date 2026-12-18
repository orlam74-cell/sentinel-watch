<?php
// Test helper (not part of the plugin): unit checks and the PHP check with php.net answers faked.
use NalO\SentinelWatch\Core\Cvss;
use NalO\SentinelWatch\Core\Versions;
use NalO\SentinelWatch\Core\Php_Check;
$out = array();
$out['cvss'] = array( Cvss::score( 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' ), Cvss::score( 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N' ), Cvss::score( 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:N' ), Cvss::score( 'garbage' ) );
$out['versions'] = array(
	Versions::compare( '1.0', '1.0.0' ),
	Versions::compare( '9.1.1.1', '9.1.2' ),
	Versions::compare( '10.0', '9.9.9' ),
	Versions::in_range( '9.1.1', '9.0.0', '', '9.1.1.1' ),
	Versions::in_range( '9.1.2', '9.0.0', '', '9.1.1.1' ),
	Versions::in_range( '8.9', '9.0.0', '', '9.1.1.1' ),
	Versions::in_range( '4.6.4', '0', '4.6.5', '' ),
	Versions::in_range( '4.6.5', '0', '4.6.5', '' ),
);
$urls = array();
add_filter(
	'pre_http_request',
	static function ( $pre, $args, $url ) use ( &$urls ) {
		if ( str_starts_with( $url, 'https://www.php.net/releases/' ) ) {
			$urls[] = $url . ' UA=' . $args['user-agent'];
			parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $q );
			$latest = array( '8.1' => '8.1.34', '8.3' => '8.3.38' );
			return array(
				'headers'  => array(),
				'body'     => wp_json_encode( array( 'tags' => array( 'security' ), 'date' => '17 Dec 2026', 'version' => $latest[ $q['version'] ] ?? '0', 'supported_versions' => array( '8.2', '8.3', '8.4', '8.5', '8.6' ) ) ),
				'response' => array( 'code' => 200, 'message' => 'OK' ),
				'cookies'  => array(),
			);
		}
		return $pre;
	},
	10,
	3
);
$php = array();
foreach ( array( '8.1.29', '8.3.20', '8.3.38' ) as $v ) {
	delete_transient( Php_Check::CACHE_KEY );
	$f = static fn() => $v;
	add_filter( 'sntw_php_version', $f );
	$php[ $v ] = array_map( static fn( $x ) => $x->rule_id . ':' . $x->severity, Php_Check::findings( 'vulns' ) );
	remove_filter( 'sntw_php_version', $f );
}
delete_transient( Php_Check::CACHE_KEY );
$out['php']  = $php;
$out['urls'] = $urls;
echo wp_json_encode( $out );
