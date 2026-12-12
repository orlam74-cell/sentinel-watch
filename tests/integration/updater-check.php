<?php
/**
 * Updater checks with a faked GitHub API (no network). Run with wp eval-file.
 * Not part of the plugin ZIP.
 *
 * @package NalO\SentinelWatch\Tests
 */

use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Core\Updater;

$repo   = SNTW_UPDATE_REPO;
$zip    = '/tmp/sntw-fake-package.zip';
file_put_contents( $zip, 'fake package bytes' );
$good   = hash_file( 'sha256', $zip );
$sha    = $good;
$seen   = array();
$assets = static function ( string $v ) use ( $repo ): array {
	$base = "https://github.com/$repo/releases/download/v$v/";
	return array(
		array( 'name' => "sentinel-watch-$v.zip", 'browser_download_url' => $base . "sentinel-watch-$v.zip" ),
		array( 'name' => "sentinel-watch-$v.zip.sha256", 'browser_download_url' => $base . "sentinel-watch-$v.zip.sha256" ),
	);
};
add_filter(
	'pre_http_request',
	static function ( $pre, $args, $url ) use ( &$seen, &$sha, $zip, $assets ) {
		$seen[] = array( 'url' => $url, 'ua' => $args['user-agent'] ?? '', 'cookies' => count( (array) ( $args['cookies'] ?? array() ) ), 'headers' => $args['headers'] ?? array() );
		if ( str_contains( $url, 'api.github.com' ) ) {
			$body = wp_json_encode( array( 'tag_name' => 'v9.9.9', 'draft' => false, 'prerelease' => false, 'body' => "Notes <script>x</script>", 'published_at' => '2026-12-11T10:00:00Z', 'assets' => $assets( '9.9.9' ) ) );
			return array( 'headers' => array(), 'body' => $body, 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => null );
		}
		if ( str_ends_with( $url, '.sha256' ) ) {
			return array( 'headers' => array(), 'body' => $sha . "  sentinel-watch-9.9.9.zip\n", 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => null );
		}
		if ( str_ends_with( $url, '.zip' ) ) {
			copy( $zip, $args['filename'] );
			return array( 'headers' => array(), 'body' => '', 'response' => array( 'code' => 200, 'message' => 'OK' ), 'cookies' => array(), 'filename' => $args['filename'] );
		}
		return new WP_Error( 'blocked', 'unexpected request ' . $url );
	},
	10,
	3
);

$out    = array();
$plugin = plugin_basename( SNTW_FILE );

Updater::flush();
$update               = apply_filters( 'update_plugins_github.com', false, array(), $plugin );
$out['update']        = $update;
$out['other_plugin']  = apply_filters( 'update_plugins_github.com', false, array(), 'akismet/akismet.php' );
$info                 = apply_filters( 'plugins_api', false, 'plugin_information', (object) array( 'slug' => 'sentinel-watch' ) );
$out['info_version']  = is_object( $info ) ? $info->version : null;
$out['notes_escaped'] = is_object( $info ) && ! str_contains( $info->sections['changelog'], '<script>' );

// Download with matching checksum.
$file             = Updater::pre_download( false, $update['package'] ?? '' );
$out['good']      = is_string( $file ) && hash_file( 'sha256', $file ) === $good;
// Checksum mismatch.
$sha              = str_repeat( 'a', 64 );
$bad              = Updater::pre_download( false, $update['package'] ?? '' );
$out['mismatch']  = is_wp_error( $bad ) ? $bad->get_error_code() : 'accepted';
// Foreign package URL is left to WordPress; an unknown asset of our repo is refused.
$out['foreign']   = Updater::pre_download( false, 'https://downloads.wordpress.org/plugin/akismet.zip' );
$unknown          = Updater::pre_download( false, "https://github.com/$repo/releases/download/v1.0.0/other.zip" );
$out['unknown']   = is_wp_error( $unknown ) ? $unknown->get_error_code() : 'accepted';
// Releases without a checksum asset or drafts are ignored.
$out['no_sha']    = Updater::parse_release( array( 'tag_name' => 'v1.2.3', 'assets' => array_slice( $assets( '1.2.3' ), 0, 1 ) ) );
$out['draft']     = Updater::parse_release( array( 'tag_name' => 'v1.2.3', 'draft' => true, 'assets' => $assets( '1.2.3' ) ) );
$out['other_repo'] = Updater::parse_release( array( 'tag_name' => 'v1.2.3', 'assets' => array( array( 'name' => 'sentinel-watch-1.2.3.zip', 'browser_download_url' => 'https://github.com/evil/x/releases/download/v1.2.3/sentinel-watch-1.2.3.zip' ), array( 'name' => 'sentinel-watch-1.2.3.zip.sha256', 'browser_download_url' => 'https://github.com/evil/x/releases/download/v1.2.3/sentinel-watch-1.2.3.zip.sha256' ) ) ) );

// Switched off: no request at all.
$before = count( $seen );
$s      = Settings::all();
$s['update_check'] = false;
update_option( Settings::OPTION, $s );
Updater::flush();
$out['off_update']   = apply_filters( 'update_plugins_github.com', false, array(), $plugin );
$out['off_requests'] = count( $seen ) - $before;
$s['update_check']   = true;
update_option( Settings::OPTION, $s );
Updater::flush();

$out['requests'] = $seen;
$out['site_url'] = home_url();
echo wp_json_encode( $out );
