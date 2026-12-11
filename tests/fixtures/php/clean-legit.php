<?php
/**
 * Normal plugin code: must not produce findings.
 * Comment mentions eval( base64_decode( $_POST ) ) but comments are ignored.
 */
function sw_fixture_render( $atts ) {
	$atts  = shortcode_atts( array( 'id' => 0 ), $atts );
	$token = base64_encode( wp_json_encode( $atts ) );
	$data  = json_decode( base64_decode( $token ), true );
	$cb    = 'sanitize_text_field';
	$value = $cb( $data['id'] );
	$items = array_map( 'intval', (array) $value );
	usort( $items, function ( $a, $b ) { return $a <=> $b; } );
	echo esc_html( implode( ',', $items ) );
	$this_is_fine = preg_replace( '/[\x00-\x1F]/', '', 'abc' );
	include __DIR__ . '/templates/view.php';
	return isset( $_GET['page'] ) ? sanitize_key( $_GET['page'] ) : '';
}
