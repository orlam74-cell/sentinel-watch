<?php
/**
 * Test environment only (loaded with auto_prepend_file from outside the WordPress folder):
 * route outgoing HTTPS through the sandbox egress proxy and trust its CA.
 * Not part of the plugin.
 */
if ( ! defined( 'WP_PROXY_HOST' ) ) {
	define( 'WP_PROXY_HOST', getenv( 'SNTW_PROXY_HOST' ) ?: '172.18.0.1' );
	define( 'WP_PROXY_PORT', '3128' );
}
$GLOBALS['wp_filter']['http_request_args'][10][] = array(
	'function'      => static function ( $args ) {
		$args['sslcertificates'] = '/usr/local/etc/php/sntw-ca.pem';
		return $args;
	},
	'accepted_args' => 1,
);
