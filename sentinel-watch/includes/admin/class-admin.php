<?php
/**
 * Admin screens: menu, assets, settings registration and form handlers.
 *
 * Every screen and handler requires manage_options. Form handlers use admin-post.php with nonces,
 * so all actions also work without JavaScript.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Repair;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Admin.
 */
final class Admin {

	public const CAP           = 'manage_options';
	public const PAGE_DASH     = 'sentinel-watch';
	public const PAGE_FINDINGS = 'sentinel-watch-findings';
	public const PAGE_HISTORY  = 'sentinel-watch-history';
	public const PAGE_SETTINGS = 'sentinel-watch-settings';
	public const PAGE_QUAR     = 'sentinel-watch-quarantine';
	public const PAGE_REPAIR   = 'sentinel-watch-repair';
	public const PAGE_COMPS    = 'sentinel-watch-components';

	/**
	 * Hooks.
	 */
	public static function register(): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_action( 'admin_init', array( self::class, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'assets' ) );
		add_action( 'admin_post_sntw_start_scan', array( self::class, 'handle_start_scan' ) );
		add_action( 'admin_post_sntw_review', array( self::class, 'handle_review' ) );
		add_action( 'admin_post_sntw_lock_baseline', array( self::class, 'handle_lock_baseline' ) );
		add_action( 'admin_post_sntw_export', array( self::class, 'handle_export' ) );
		add_action( 'admin_post_sntw_quarantine', array( self::class, 'handle_quarantine' ) );
		add_action( 'admin_post_sntw_quarantine_restore', array( self::class, 'handle_quarantine_restore' ) );
		add_action( 'admin_post_sntw_quarantine_delete', array( self::class, 'handle_quarantine_delete' ) );
		add_action( 'admin_post_sntw_quarantine_group', array( self::class, 'handle_quarantine_group' ) );
		add_action( 'admin_post_sntw_quarantine_bulk', array( self::class, 'handle_quarantine_bulk' ) );
		add_action( 'admin_post_sntw_quarantine_list_bulk', array( self::class, 'handle_quarantine_list_bulk' ) );
		add_action( 'admin_post_sntw_repair', array( self::class, 'handle_repair' ) );
		add_action( 'admin_post_sntw_repair_restore', array( self::class, 'handle_repair_restore' ) );
		add_action( 'admin_post_sntw_hide_users', array( self::class, 'handle_hide_users' ) );
		add_action( 'admin_post_sntw_component_added', array( self::class, 'handle_component_added' ) );
		add_action( 'admin_post_sntw_quick_quarantine', array( Quick_Actions::class, 'handle' ) );
		add_action( 'admin_post_sntw_update_check', array( self::class, 'handle_update_check' ) );
		add_action( 'admin_post_sntw_vuln_sync', array( self::class, 'handle_vuln_sync' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( SNTW_FILE ), array( self::class, 'action_links' ) );
	}

	/**
	 * Menu entries.
	 */
	public static function menu(): void {
		$icon = 'data:image/svg+xml;base64,' . base64_encode( '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="2" stroke-linejoin="round"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M8.5 12.5l2.5 2.5 4.5-5" stroke-linecap="round"/></svg>' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- data URI for the menu icon.
		add_menu_page( SNTW_PRODUCT_NAME, SNTW_PRODUCT_NAME, self::CAP, self::PAGE_DASH, array( self::class, 'render_dashboard' ), $icon, 81 );
		add_submenu_page( self::PAGE_DASH, __( 'Dashboard', 'sentinel-watch' ), __( 'Dashboard', 'sentinel-watch' ), self::CAP, self::PAGE_DASH, array( self::class, 'render_dashboard' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Findings', 'sentinel-watch' ), __( 'Findings', 'sentinel-watch' ), self::CAP, self::PAGE_FINDINGS, array( self::class, 'render_findings' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Plugins and themes', 'sentinel-watch' ), __( 'Plugins and themes', 'sentinel-watch' ), self::CAP, self::PAGE_COMPS, array( self::class, 'render_components' ) );
		add_submenu_page( self::PAGE_DASH, __( 'File history', 'sentinel-watch' ), __( 'File history', 'sentinel-watch' ), self::CAP, self::PAGE_HISTORY, array( self::class, 'render_history' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Quarantine', 'sentinel-watch' ), __( 'Quarantine', 'sentinel-watch' ), self::CAP, self::PAGE_QUAR, array( self::class, 'render_quarantine' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Repair', 'sentinel-watch' ), __( 'Repair', 'sentinel-watch' ), self::CAP, self::PAGE_REPAIR, array( self::class, 'render_repair' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Settings', 'sentinel-watch' ), __( 'Settings', 'sentinel-watch' ), self::CAP, self::PAGE_SETTINGS, array( self::class, 'render_settings' ) );
	}

	/**
	 * Settings link on the plugins screen.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public static function action_links( array $links ): array {
		array_unshift( $links, '<a href="' . esc_url( self::url( self::PAGE_DASH ) ) . '">' . esc_html__( 'Dashboard', 'sentinel-watch' ) . '</a>' );
		return $links;
	}

	/**
	 * Register the option with its sanitize callback.
	 */
	public static function register_settings(): void {
		register_setting(
			'sntw_settings',
			Settings::OPTION,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( Settings::class, 'sanitize' ),
				'default'           => Settings::defaults(),
				'show_in_rest'      => false,
			)
		);
	}

	/**
	 * Is this one of our screens?
	 */
	public static function is_our_screen(): bool {
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only selects which screen to show.
		return in_array( $page, array( self::PAGE_DASH, self::PAGE_FINDINGS, self::PAGE_HISTORY, self::PAGE_SETTINGS, self::PAGE_QUAR, self::PAGE_REPAIR, self::PAGE_COMPS ), true );
	}

	/**
	 * Styles and scripts, only on our screens.
	 */
	public static function assets(): void {
		if ( ! self::is_our_screen() ) {
			return;
		}
		wp_enqueue_style( 'sntw-admin', SNTW_URL . 'assets/css/admin.css', array(), SNTW_VERSION );
		wp_enqueue_script( 'sntw-admin', SNTW_URL . 'assets/js/admin.js', array(), SNTW_VERSION, true );
		wp_localize_script(
			'sntw-admin',
			'sntwAdmin',
			array(
				'rest'  => esc_url_raw( rest_url( Rest_Controller::NAMESPACE ) ),
				'nonce' => wp_create_nonce( 'wp_rest' ),
				'i18n'  => array(
					'starting' => __( 'Starting scan…', 'sentinel-watch' ),
					'running'  => __( 'Scan running', 'sentinel-watch' ),
					'done'     => __( 'Scan finished. Reloading the results…', 'sentinel-watch' ),
					'failed'   => __( 'The scan could not continue. It will resume automatically via WP-Cron, or start it again.', 'sentinel-watch' ),
					'files'    => __( 'files', 'sentinel-watch' ),
					'select'   => __( 'Select at least one finding.', 'sentinel-watch' ),
				),
			)
		);
	}

	/**
	 * URL of one of our screens.
	 *
	 * @param string               $page Page slug.
	 * @param array<string,scalar> $args Extra args.
	 */
	public static function url( string $page, array $args = array() ): string {
		return add_query_arg( array_merge( array( 'page' => $page ), $args ), admin_url( 'admin.php' ) );
	}

	/**
	 * Stop unless the user may manage the plugin.
	 */
	private static function require_cap(): void {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'sentinel-watch' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Store a one-time notice for the current user.
	 *
	 * @param string $message Message.
	 * @param string $type    success|error|warning|info.
	 */
	public static function flash( string $message, string $type = 'success' ): void {
		set_transient(
			'sntw_notice_' . get_current_user_id(),
			array(
				'message' => $message,
				'type'    => $type,
			),
			5 * MINUTE_IN_SECONDS
		);
	}

	/**
	 * Print and clear the one-time notice.
	 */
	public static function print_flash(): void {
		$key    = 'sntw_notice_' . get_current_user_id();
		$notice = get_transient( $key );
		if ( ! is_array( $notice ) ) {
			return;
		}
		delete_transient( $key );
		$type = in_array( $notice['type'] ?? '', array( 'success', 'error', 'warning', 'info' ), true ) ? $notice['type'] : 'info';
		printf(
			'<div class="notice notice-%1$s sntw-notice" role="status"><p>%2$s</p></div>',
			esc_attr( $type ),
			esc_html( (string) ( $notice['message'] ?? '' ) )
		);
	}

	/**
	 * Read finding filters from a request array.
	 *
	 * @param array<string,mixed> $src Raw request ($_GET or $_POST).
	 * @return array<string,string>
	 */
	public static function filters( array $src ): array {
		$get      = static function ( string $key ) use ( $src ): string {
			return isset( $src[ $key ] ) && is_scalar( $src[ $key ] ) ? sanitize_text_field( wp_unslash( (string) $src[ $key ] ) ) : '';
		};
		$out      = array();
		$severity = sanitize_key( $get( 'severity' ) );
		if ( in_array( $severity, Severity::all(), true ) ) {
			$out['severity'] = $severity;
		}
		$status = sanitize_key( $get( 'status' ) );
		if ( in_array( $status, array_merge( array( 'active', 'all' ), Findings_Repo::statuses() ), true ) ) {
			$out['status'] = $status;
		}
		$module = sanitize_key( $get( 'module' ) );
		if ( '' !== $module ) {
			$out['module'] = $module;
		}
		$type = strtolower( preg_replace( '/[^a-zA-Z0-9]/', '', $get( 'type' ) ) );
		if ( '' !== $type ) {
			$out['type'] = substr( $type, 0, 12 );
		}
		foreach ( array( 'date_from', 'date_to' ) as $key ) {
			$value = $get( $key );
			if ( preg_match( '/^\d{4}-\d{2}-\d{2}$/', $value ) ) {
				$out[ $key ] = $value;
			}
		}
		$install = $get( 'install' );
		if ( 'main' === $install || in_array( $install, Paths::nested_installs(), true ) ) {
			$out['install'] = $install;
		}
		$component = $get( 'component' );
		if ( '' !== $component && isset( Components::all()[ $component ] ) ) {
			$out['component'] = $component;
			$out['prefixes']  = array( $component );
		}
		$publisher = $get( 'publisher' );
		if ( '' !== $publisher && ! isset( $out['component'] ) ) {
			$publishers = Components::publishers();
			if ( isset( $publishers[ $publisher ] ) ) {
				$out['publisher'] = $publisher;
				$out['prefixes']  = $publishers[ $publisher ];
			}
		}
		$search = $get( 's' );
		if ( '' !== $search ) {
			$out['search'] = substr( $search, 0, 200 );
		}
		$orderby = sanitize_key( $get( 'orderby' ) );
		if ( in_array( $orderby, array( 'severity', 'date', 'path', 'module', 'status' ), true ) ) {
			$out['orderby'] = $orderby;
		}
		$order = strtolower( $get( 'order' ) );
		if ( in_array( $order, array( 'asc', 'desc' ), true ) ) {
			$out['order'] = $order;
		}
		return $out;
	}

	/**
	 * Map filters back to URL args (search uses "s").
	 *
	 * @param array<string,string> $filters Filters.
	 * @return array<string,string>
	 */
	public static function filter_args( array $filters ): array {
		unset( $filters['prefixes'] );
		if ( isset( $filters['search'] ) ) {
			$filters['s'] = $filters['search'];
			unset( $filters['search'] );
		}
		return $filters;
	}

	/**
	 * Safe redirect back to one of our screens.
	 *
	 * @param string $fallback Fallback URL.
	 */
	private static function redirect_back( string $fallback ): void {
		$target = wp_get_referer();
		wp_safe_redirect( $target ? $target : $fallback );
		exit;
	}

	/**
	 * Form: start a scan (no-JS fallback).
	 */
	public static function handle_start_scan(): void {
		self::require_cap();
		check_admin_referer( 'sntw_start_scan' );
		$result = Scan_Runner::start( 'manual' );
		if ( ! empty( $result['ok'] ) ) {
			Scan_Runner::run_batch( (int) $result['scan_id'], 10.0 );
			self::flash( __( 'The scan has started. It continues in the background; reload this page to see progress.', 'sentinel-watch' ) );
		} else {
			self::flash( (string) $result['message'], 'error' );
		}
		wp_safe_redirect( self::url( self::PAGE_DASH ) );
		exit;
	}

	/**
	 * Form: review findings.
	 */
	public static function handle_review(): void {
		self::require_cap();
		check_admin_referer( 'sntw_review' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$action = isset( $_POST['review_action'] ) ? sanitize_key( wp_unslash( $_POST['review_action'] ) ) : '';
		$scope  = isset( $_POST['scope'] ) ? sanitize_key( wp_unslash( $_POST['scope'] ) ) : 'finding';
		$ids    = isset( $_POST['ids'] ) ? array_map( 'absint', (array) wp_unslash( $_POST['ids'] ) ) : array();
		$reason = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		$dir    = isset( $_POST['dir'] ) ? sanitize_text_field( wp_unslash( $_POST['dir'] ) ) : '';
		// phpcs:enable
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		if ( ! empty( $_POST['all_matching'] ) && '1' === $_POST['all_matching'] ) {
			$filters = self::filters( isset( $_POST['f'] ) && is_array( $_POST['f'] ) ? wp_unslash( $_POST['f'] ) : array() ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized in filters().
			$ids     = Findings_Repo::ids_matching( $filters );
		}
		$bulk_q    = ! empty( $_POST['bulk_quarantine'] );
		$component = isset( $_POST['f']['component'] ) ? sanitize_text_field( wp_unslash( $_POST['f']['component'] ) ) : '';
		// phpcs:enable
		if ( $bulk_q ) {
			self::start_bulk_quarantine( $ids, $component );
		}
		$result = Review_Service::apply( $action, $scope, $ids, $reason, $dir );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		self::redirect_back( self::url( self::PAGE_FINDINGS ) );
	}

	/**
	 * Form: lock the baseline (requires explicit confirmation checkbox).
	 */
	public static function handle_lock_baseline(): void {
		self::require_cap();
		check_admin_referer( 'sntw_lock_baseline' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		if ( empty( $_POST['confirm'] ) ) {
			self::flash( __( 'Tick the confirmation box to lock the baseline.', 'sentinel-watch' ), 'error' );
			self::redirect_back( self::url( self::PAGE_DASH ) );
		}
		$reason = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		// phpcs:enable
		$result = Baseline::lock( $reason );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		self::redirect_back( self::url( self::PAGE_DASH ) );
	}

	/**
	 * Form: move the file of a finding into quarantine (requires the confirmation checkbox).
	 */
	public static function handle_quarantine(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$finding_id = isset( $_POST['finding'] ) ? absint( $_POST['finding'] ) : 0;
		$reason     = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		$confirmed  = ! empty( $_POST['confirm'] );
		$sha        = isset( $_POST['sha256'] ) ? sanitize_key( wp_unslash( $_POST['sha256'] ) ) : '';
		// phpcs:enable
		$row  = Findings_Repo::get( $finding_id );
		$back = self::url( self::PAGE_QUAR, array( 'confirm' => $finding_id ) );
		if ( ! $row ) {
			self::flash( __( 'Finding not found.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( self::url( self::PAGE_FINDINGS ) );
			exit;
		}
		if ( ! $confirmed ) {
			self::flash( __( 'Tick the confirmation box to move the file to quarantine.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		$abs = Paths::absolute( (string) $row->path );
		if ( '' === $sha || ! is_file( $abs ) || ! hash_equals( $sha, (string) hash_file( 'sha256', $abs ) ) ) {
			self::flash( __( 'The file changed after you opened the confirmation. Nothing was changed; check it again.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		$result = Quarantine::place( (string) $row->path, $reason );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		wp_safe_redirect( $result['ok'] ? self::url( self::PAGE_QUAR ) : $back );
		exit;
	}

	/**
	 * Form: move the added files of a plugin to quarantine (through the bulk confirmation screen).
	 */
	public static function handle_component_added(): void {
		self::require_cap();
		check_admin_referer( 'sntw_component_added' );
		$prefix = isset( $_POST['component'] ) ? sanitize_text_field( wp_unslash( $_POST['component'] ) ) : '';
		$items  = \NalO\SentinelWatch\Storage\Component_Report::get()['items'];
		$back   = self::url( self::PAGE_COMPS );
		if ( '' === $prefix || ! isset( $items[ $prefix ] ) || \NalO\SentinelWatch\Storage\Component_Report::MODIFIED !== $items[ $prefix ]['verdict'] ) {
			self::flash( __( 'This plugin has no files that differ from its official version (any more). Run a new scan.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		$paths = \NalO\SentinelWatch\Storage\Files_Repo::paths_with_checksum_under( $prefix, 'extra' );
		if ( ! $paths ) {
			self::flash( __( 'This plugin has no added files. Modified files are best fixed with a clean reinstall.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		self::start_bulk_paths( $paths );
	}

	/**
	 * Link: check GitHub for a new version now and show the result.
	 */
	public static function handle_update_check(): void {
		self::require_cap();
		check_admin_referer( 'sntw_update_check' );
		if ( ! \NalO\SentinelWatch\Core\Updater::enabled() ) {
			self::flash( __( 'The update check is switched off in the settings.', 'sentinel-watch' ), 'error' );
		} else {
			\NalO\SentinelWatch\Core\Updater::check_now();
			$status = get_option( \NalO\SentinelWatch\Core\Updater::STATUS_OPTION, array() );
			self::flash( \NalO\SentinelWatch\Core\Updater::status_text(), 'ok' === ( $status['code'] ?? '' ) ? 'success' : 'error' );
		}
		wp_safe_redirect( self::url( self::PAGE_SETTINGS ) );
		exit;
	}

	/**
	 * Link: update the vulnerability data now (within a time budget; the rest continues by cron).
	 */
	public static function handle_vuln_sync(): void {
		self::require_cap();
		check_admin_referer( 'sntw_vuln_sync' );
		$result = \NalO\SentinelWatch\Core\Vuln_Feed::run( 25.0 );
		if ( ! $result['done'] ) {
			\NalO\SentinelWatch\Core\Scheduler::vuln_continue_soon();
			self::flash( $result['message'] . ' ' . __( 'The rest continues in the background; refresh this page in a minute.', 'sentinel-watch' ), 'success' );
		} else {
			self::flash( $result['message'] . ( $result['ok'] ? ' ' . __( 'Run a scan to update the findings.', 'sentinel-watch' ) : '' ), $result['ok'] ? 'success' : 'error' );
		}
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : self::url( self::PAGE_SETTINGS ) );
		exit;
	}

	/**
	 * Remember a list of files for bulk quarantine and open its confirmation screen.
	 *
	 * @param string[] $paths Relative paths.
	 */
	public static function start_bulk_for( array $paths ): void {
		self::start_bulk_paths( $paths );
	}

	/**
	 * Remember a list of files for bulk quarantine and open its confirmation screen.
	 *
	 * @param string[] $paths Relative paths.
	 */
	private static function start_bulk_paths( array $paths ): void {
		$token = strtolower( wp_generate_password( 12, false ) );
		set_transient(
			self::bulk_key( $token ),
			array(
				'paths'     => array_values( array_slice( $paths, 0, 5000 ) ),
				'component' => '',
			),
			HOUR_IN_SECONDS
		);
		wp_safe_redirect( self::url( self::PAGE_QUAR, array( 'bulk' => $token ) ) );
		exit;
	}

	/**
	 * Remember a selection for bulk quarantine and open its confirmation screen.
	 *
	 * @param int[]  $ids       Finding ids.
	 * @param string $component Plugin or theme folder from the filter, if any.
	 */
	private static function start_bulk_quarantine( array $ids, string $component ): void {
		$paths = array();
		foreach ( array_slice( array_unique( array_filter( $ids ) ), 0, 5000 ) as $id ) {
			$row = Findings_Repo::get( (int) $id );
			if ( $row && '' !== (string) $row->path && '/' !== ( (string) $row->path )[0] ) {
				$paths[ (string) $row->path ] = true;
			}
		}
		if ( ! $paths ) {
			self::flash( __( 'None of the selected findings belongs to a file.', 'sentinel-watch' ), 'error' );
			self::redirect_back( self::url( self::PAGE_FINDINGS ) );
		}
		$token = strtolower( wp_generate_password( 12, false ) );
		set_transient(
			self::bulk_key( $token ),
			array(
				'paths'     => array_keys( $paths ),
				'component' => isset( Components::all()[ $component ] ) ? $component : '',
			),
			HOUR_IN_SECONDS
		);
		wp_safe_redirect( self::url( self::PAGE_QUAR, array( 'bulk' => $token ) ) );
		exit;
	}

	/**
	 * Transient key of a bulk selection, bound to the current user.
	 *
	 * @param string $token Token.
	 */
	private static function bulk_key( string $token ): string {
		return 'sntw_bulk_' . get_current_user_id() . '_' . preg_replace( '/[^a-z0-9]/', '', $token );
	}

	/**
	 * What would happen to each file of a bulk selection.
	 *
	 * @param string[] $paths          Paths with findings.
	 * @param string   $component      Folder of the filtered plugin or theme ('' for none).
	 * @param bool     $include_folder Also the other files of that folder.
	 * @return array<int,array<string,mixed>>
	 */
	private static function bulk_plan( array $paths, string $component, bool $include_folder ): array {
		$list    = array_fill_keys( $paths, true );
		$folders = array();
		// A finding about a whole plugin or theme folder: the folder is moved as a whole, with one confirmation.
		// Only when that is not possible are the files in it with a finding listed one by one.
		foreach ( $paths as $path ) {
			$path = (string) $path;
			$abs  = Paths::absolute( $path );
			if ( ! is_dir( $abs ) || is_link( $abs ) ) {
				continue;
			}
			$refusal = Quarantine::folder_refusal( $path );
			if ( '' === $refusal ) {
				$folders[ $path ] = '';
				continue;
			}
			$folders[ $path ] = $refusal;
			foreach ( Findings_Repo::open_paths_under( $path ) as $inner ) {
				if ( ! isset( $list[ $inner ] ) && is_file( Paths::absolute( $inner ) ) ) {
					$list[ $inner ] = true;
				}
			}
		}
		if ( $include_folder && '' !== $component ) {
			foreach ( array_keys( \NalO\SentinelWatch\Storage\Files_Repo::hashes_under( $component ) ) as $path ) {
				if ( ! isset( $list[ (string) $path ] ) ) {
					$list[ (string) $path ] = false;
				}
			}
		}
		// Files inside a folder that moves as a whole are covered by that folder.
		foreach ( array_keys( $list ) as $path ) {
			foreach ( $folders as $folder => $refusal ) {
				if ( '' === $refusal && str_starts_with( (string) $path, $folder . '/' ) ) {
					unset( $list[ $path ] );
					break;
				}
			}
		}
		$records = \NalO\SentinelWatch\Storage\Files_Repo::get_many( array_keys( $list ) );
		$out     = array();
		foreach ( $list as $path => $has_finding ) {
			$path = (string) $path;
			if ( isset( $folders[ $path ] ) ) {
				$files = '' === $folders[ $path ] ? Quarantine::folder_files( $path ) : array(
					'files' => array(),
					'size'  => 0,
				);
				$info  = Quarantine::component_folder( $path );
				$out[] = array(
					'path'      => $path,
					'finding'   => true,
					'refusal'   => $folders[ $path ],
					'verified'  => false,
					'extension' => true,
					'size'      => (int) $files['size'],
					'is_dir'    => true,
					'files'     => count( $files['files'] ),
					'type'      => $info ? $info['type'] : '',
					'active'    => Quarantine::active_plugins_in( $path ),
					'single'    => '',
				);
				continue;
			}
			$record = $records[ $path ] ?? null;
			$abs    = Paths::absolute( $path );
			$out[]  = array(
				'path'      => $path,
				'finding'   => (bool) $has_finding,
				'refusal'   => Quarantine::refusal( $path ),
				'verified'  => $record && 'match' === (string) $record->checksum_status,
				'extension' => Quarantine::in_extension( $path ),
				'size'      => is_file( $abs ) ? (int) filesize( $abs ) : 0,
				'is_dir'    => false,
				'repair'    => self::repair_kind_for( $path ),
				// Must-use plugins, files in the main folder and known hosting files: one at a time only
				// (a selection of just this file is that one time).
				'single'    => 1 === count( $list ) ? '' : \NalO\SentinelWatch\Core\Host_Files::single_only( $path ),
			);
		}
		return $out;
	}

	/**
	 * The repair for a file that is cleaned instead of quarantined: the main .htaccess or
	 * wp-config.php of an installation ('' for other files).
	 *
	 * @param string $path Relative path.
	 */
	public static function repair_kind_for( string $path ): string {
		$folder = dirname( $path );
		$folder = '.' === $folder ? '' : $folder;
		if ( ! in_array( $folder, Repair::installs(), true ) ) {
			return '';
		}
		$name = basename( $path );
		if ( '.htaccess' === $name ) {
			return Repair::KIND_HTACCESS;
		}
		return 'wp-config.php' === $name ? Repair::KIND_SALTS : '';
	}

	/**
	 * Form: move the files of a bulk selection to quarantine.
	 */
	public static function handle_quarantine_bulk(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine_bulk' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$token    = isset( $_POST['bulk'] ) ? sanitize_key( wp_unslash( $_POST['bulk'] ) ) : '';
		$reason   = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		$verified = ! empty( $_POST['include_verified'] );
		$folder   = ! empty( $_POST['include_folder'] );
		$confirm  = ! empty( $_POST['confirm'] );
		// phpcs:enable
		$data = get_transient( self::bulk_key( $token ) );
		$back = self::url(
			self::PAGE_QUAR,
			array(
				'bulk'   => $token,
				'folder' => $folder ? 1 : 0,
			)
		);
		if ( ! is_array( $data ) ) {
			self::flash( __( 'This selection has expired. Select the findings again.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( self::url( self::PAGE_FINDINGS ) );
			exit;
		}
		if ( ! $confirm ) {
			self::flash( __( 'Tick the confirmation box to move the files to quarantine.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		$moved   = 0;
		$folders = 0;
		$skipped = 0;
		$cleaned = 0;
		$failed  = array();
		foreach ( self::bulk_plan( (array) $data['paths'], (string) $data['component'], $folder ) as $item ) {
			// A main .htaccess is cleaned instead (same confirmation); wp-config.php is left for Repair.
			if ( ! empty( $item['repair'] ) ) {
				if ( Repair::KIND_HTACCESS === $item['repair'] ) {
					$install = dirname( $item['path'] );
					$install = '.' === $install ? '' : $install;
					$plan    = Repair::preview( Repair::KIND_HTACCESS, $install, array( 'keep' => null ) );
					$result  = ! empty( $plan['ok'] ) ? Repair::apply(
						Repair::KIND_HTACCESS,
						$install,
						(string) $plan['sha256'],
						array(
							'keep'   => (array) $plan['keep'],
							'create' => false,
							'reason' => $reason,
						)
					) : array(
						'ok'      => false,
						'message' => (string) ( $plan['message'] ?? '' ),
					);
					if ( $result['ok'] ) {
						++$cleaned;
					} else {
						$failed[] = $item['path'] . ': ' . $result['message'];
					}
				}
				continue;
			}
			if ( '' !== $item['refusal'] || '' !== $item['single'] || ( $item['verified'] && ! $verified ) ) {
				++$skipped;
				continue;
			}
			$result = $item['is_dir'] ? Quarantine::place_folder( $item['path'], $reason ) : Quarantine::place( $item['path'], $reason );
			if ( $result['ok'] && $item['is_dir'] ) {
				++$folders;
				$moved += (int) ( $result['count'] ?? 0 );
			} elseif ( $result['ok'] ) {
				++$moved;
			} else {
				$failed[] = $item['path'] . ': ' . $result['message'];
			}
		}
		delete_transient( self::bulk_key( $token ) );
		/* translators: 1: files moved, 2: files skipped, 3: files that failed. */
		$message = sprintf( __( '%1$d files moved to quarantine, %2$d skipped, %3$d failed.', 'sentinel-watch' ), $moved, $skipped, count( $failed ) );
		if ( $cleaned && ! $moved && ! $skipped && ! $failed && ! $folders ) {
			$message = '';
		}
		if ( $cleaned ) {
			/* translators: %d: number of .htaccess files. */
			$message = trim( $message . ' ' . sprintf( _n( '%d .htaccess was cleaned (backup made first).', '%d .htaccess files were cleaned (backups made first).', $cleaned, 'sentinel-watch' ), $cleaned ) );
		}
		if ( $folders ) {
			/* translators: %d: number of plugins or themes. */
			$message = sprintf( _n( '%d plugin or theme was moved to quarantine as a whole and no longer runs on the website.', '%d plugins or themes were moved to quarantine as a whole and no longer run on the website.', $folders, 'sentinel-watch' ), $folders ) . ' ' . $message;
		}
		if ( $failed ) {
			$message .= ' ' . implode( ' · ', array_slice( $failed, 0, 5 ) );
		}
		self::flash( $message, $failed ? 'error' : 'success' );
		wp_safe_redirect( self::url( self::PAGE_QUAR ) );
		exit;
	}

	/**
	 * Form: restore or delete several quarantine entries.
	 */
	public static function handle_quarantine_list_bulk(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine_list_bulk' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$ids     = isset( $_POST['ids'] ) ? array_map( 'absint', (array) wp_unslash( $_POST['ids'] ) ) : array();
		$action  = isset( $_POST['list_action'] ) ? sanitize_key( wp_unslash( $_POST['list_action'] ) ) : '';
		$confirm = ! empty( $_POST['confirm_delete'] );
		// phpcs:enable
		if ( 'delete' === $action && ! $confirm ) {
			self::flash( __( 'Tick the confirmation box to delete the copies permanently.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( self::url( self::PAGE_QUAR ) );
			exit;
		}
		$ok     = 0;
		$failed = array();
		foreach ( array_filter( $ids ) as $id ) {
			$result = 'delete' === $action ? Quarantine::delete( $id ) : Quarantine::restore( $id );
			if ( $result['ok'] ) {
				++$ok;
			} else {
				$failed[] = $result['message'];
			}
		}
		if ( 'delete' === $action ) {
			/* translators: 1: number done, 2: number failed. */
			$message = sprintf( __( '%1$d copies deleted permanently, %2$d failed.', 'sentinel-watch' ), $ok, count( $failed ) );
		} else {
			/* translators: 1: number done, 2: number failed. */
			$message = sprintf( __( '%1$d files restored, %2$d failed.', 'sentinel-watch' ), $ok, count( $failed ) );
		}
		if ( $failed ) {
			$message .= ' ' . implode( ' · ', array_slice( array_unique( $failed ), 0, 3 ) );
		}
		self::flash( $message, $failed ? 'error' : 'success' );
		wp_safe_redirect( self::url( self::PAGE_QUAR ) );
		exit;
	}

	/**
	 * Form: restore a quarantined file (one click).
	 */
	public static function handle_quarantine_restore(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine_restore' );
		$id     = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
		$result = Quarantine::restore( $id );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		wp_safe_redirect( self::url( self::PAGE_QUAR ) );
		exit;
	}

	/**
	 * Form: delete a quarantine copy permanently (requires a second confirmation).
	 */
	public static function handle_quarantine_group(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine_group' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$group     = isset( $_POST['group'] ) ? sanitize_key( wp_unslash( $_POST['group'] ) ) : '';
		$do        = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$confirmed = ! empty( $_POST['confirm'] );
		// phpcs:enable
		if ( 'delete' === $do && ! $confirmed ) {
			self::flash( __( 'Tick the confirmation box to delete the copy permanently.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( self::url( self::PAGE_QUAR ) );
			exit;
		}
		$result = 'delete' === $do ? Quarantine::delete_group( $group ) : Quarantine::restore_group( $group );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		wp_safe_redirect( self::url( self::PAGE_QUAR ) );
		exit;
	}

	/**
	 * Form: delete a quarantine copy permanently.
	 */
	public static function handle_quarantine_delete(): void {
		self::require_cap();
		check_admin_referer( 'sntw_quarantine_delete' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$id        = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0;
		$confirmed = ! empty( $_POST['confirm'] );
		$reason    = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		// phpcs:enable
		if ( ! $confirmed ) {
			self::flash( __( 'Tick the confirmation box to delete the copy permanently.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( self::url( self::PAGE_QUAR ) );
			exit;
		}
		$result = Quarantine::delete( $id, $reason );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		wp_safe_redirect( self::url( self::PAGE_QUAR ) );
		exit;
	}

	/**
	 * CSV export with the filters of the findings screen.
	 */
	public static function handle_export(): void {
		self::require_cap();
		check_admin_referer( 'sntw_export' );
		$filters = self::filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified above.
		Export::download( $filters );
		exit;
	}

	/**
	 * Read repair options from a request array.
	 *
	 * @param array<string,mixed> $src Raw request.
	 * @return array{kind:string,install:string,keep:string[],create:bool}
	 */
	private static function repair_args( array $src ): array {
		$kind    = isset( $src['repair'] ) && is_scalar( $src['repair'] ) ? sanitize_key( wp_unslash( (string) $src['repair'] ) ) : '';
		$install = isset( $src['install'] ) && is_scalar( $src['install'] ) ? Paths::normalize( sanitize_text_field( wp_unslash( (string) $src['install'] ) ) ) : '';
		$keep    = array();
		foreach ( isset( $src['keep'] ) && is_array( $src['keep'] ) ? wp_unslash( $src['keep'] ) : array() as $name ) {
			if ( is_scalar( $name ) ) {
				$keep[] = sanitize_text_field( (string) $name );
			}
		}
		return array(
			'kind'    => $kind,
			'install' => $install,
			// Without an explicit choice, the plan keeps clean plugin blocks (see Repair::htaccess_plan()).
			'keep'    => ! empty( $src['chosen'] ) ? $keep : null,
			'create'  => ! empty( $src['create'] ),
		);
	}

	/**
	 * Form: run a repair after the confirmation screen.
	 */
	public static function handle_repair(): void {
		self::require_cap();
		check_admin_referer( 'sntw_repair' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$args      = self::repair_args( $_POST );
		$sha       = isset( $_POST['sha256'] ) ? sanitize_key( wp_unslash( $_POST['sha256'] ) ) : '';
		$reason    = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		$confirmed = ! empty( $_POST['confirm'] );
		// phpcs:enable
		$back = self::url(
			self::PAGE_REPAIR,
			array_filter(
				array(
					'repair'  => $args['kind'],
					'install' => $args['install'],
					'create'  => $args['create'] ? 1 : 0,
				)
			)
		);
		if ( ! $confirmed ) {
			self::flash( __( 'Tick the confirmation box first.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( $back );
			exit;
		}
		$result = Repair::apply(
			$args['kind'],
			$args['install'],
			$sha,
			array(
				'keep'   => $args['keep'],
				'create' => $args['create'],
				'reason' => $reason,
			)
		);
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		if ( $result['ok'] && Repair::KIND_SALTS === $args['kind'] && '' === $args['install'] ) {
			// The login cookie is no longer valid: go straight to the login page.
			wp_safe_redirect( wp_login_url( self::url( self::PAGE_REPAIR ) ) );
			exit;
		}
		wp_safe_redirect( $result['ok'] || ! empty( $result['rolled_back'] ) ? self::url( self::PAGE_REPAIR ) : $back );
		exit;
	}

	/**
	 * Form: hide usernames from visitors, or make them visible again.
	 */
	public static function handle_hide_users(): void {
		self::require_cap();
		check_admin_referer( 'sntw_hide_users' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$on        = ! empty( $_POST['on'] );
		$confirmed = ! empty( $_POST['confirm'] );
		$reason    = isset( $_POST['reason'] ) ? sanitize_textarea_field( wp_unslash( $_POST['reason'] ) ) : '';
		// phpcs:enable
		if ( ! $confirmed ) {
			self::flash( __( 'Tick the confirmation box first.', 'sentinel-watch' ), 'error' );
		} else {
			$result = \NalO\SentinelWatch\Core\Hardening::set_hide_users( $on, $reason );
			self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		}
		wp_safe_redirect( self::url( self::PAGE_REPAIR ) . '#sntw-hide-users' );
		exit;
	}

	/**
	 * Form: put a backup back.
	 */
	public static function handle_repair_restore(): void {
		self::require_cap();
		check_admin_referer( 'sntw_repair_restore' );
		$id     = isset( $_POST['backup'] ) ? absint( $_POST['backup'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
		$result = Repair::restore( $id );
		self::flash( $result['message'], $result['ok'] ? 'success' : 'error' );
		wp_safe_redirect( self::url( self::PAGE_REPAIR ) );
		exit;
	}

	/**
	 * Repair screen: overview and backups, or the confirmation screen for one repair.
	 */
	public static function render_repair(): void {
		Quarantine::recheck_if_public();
		$args = self::repair_args( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only preview.
		if ( '' !== $args['kind'] ) {
			self::view(
				'repair-confirm',
				array(
					'args'         => $args,
					'plan'         => Repair::preview( $args['kind'], $args['install'], $args ),
					'availability' => Repair::availability(),
				)
			);
			return;
		}
		$installs = array();
		foreach ( Repair::installs() as $install ) {
			$installs[] = array(
				'install'  => $install,
				'config'   => Paths::relative( Repair::target( Repair::KIND_SALTS, $install ) ),
				'htaccess' => Paths::relative( Repair::target( Repair::KIND_HTACCESS, $install ) ),
				'has_ht'   => is_file( Repair::target( Repair::KIND_HTACCESS, $install ) ),
			);
		}
		self::view(
			'repair',
			array(
				'installs'     => $installs,
				'backups'      => Repair::all(),
				'availability' => Repair::availability(),
			)
		);
	}

	/**
	 * Render a view.
	 *
	 * @param string              $view View name.
	 * @param array<string,mixed> $data Variables for the view.
	 */
	private static function view( string $view, array $data ): void {
		self::require_cap();
		$file = SNTW_DIR . 'admin/views/' . $view . '.php';
		if ( ! is_readable( $file ) ) {
			return;
		}
		echo '<div class="wrap sntw-wrap">';
		// Placeholder heading keeps WordPress admin notices above our own header.
		echo '<h1 class="screen-reader-text">' . esc_html( SNTW_PRODUCT_NAME ) . '</h1>';
		self::print_flash();
		( static function ( string $sntw_file, array $sntw ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- $sntw is used by the included view.
			include $sntw_file;
		} )( $file, $data );
		Ui::out( Ui::footer() );
		echo '</div>';
	}

	/**
	 * Dashboard.
	 */
	public static function render_dashboard(): void {
		self::view( 'dashboard', Dashboard_Data::build() );
	}

	/**
	 * Plugins and themes: one verdict per component.
	 */
	public static function render_components(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only view options.
		$group  = isset( $_GET['group'] ) && 'publisher' === sanitize_key( wp_unslash( $_GET['group'] ) ) ? 'publisher' : 'component';
		$filter = isset( $_GET['verdict'] ) ? sanitize_key( wp_unslash( $_GET['verdict'] ) ) : '';
		// phpcs:enable
		$report = \NalO\SentinelWatch\Storage\Component_Report::get();
		self::view(
			'components',
			array(
				'report'   => $report,
				'group'    => $group,
				'verdict'  => $filter,
				'scan'     => $report['scan_id'] ? \NalO\SentinelWatch\Storage\Scans_Repo::get( $report['scan_id'] ) : null,
				'filtered' => Components::all(),
			)
		);
	}

	/**
	 * Findings list or detail.
	 */
	public static function render_findings(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only view selection.
		$id = isset( $_GET['finding'] ) ? absint( $_GET['finding'] ) : 0;
		if ( $id ) {
			$row = Findings_Repo::get( $id );
			self::view( 'finding-detail', array( 'row' => $row ) );
			return;
		}
		$filters  = self::filters( $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only filters.
		$per_page = 50;
		$paged    = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$result   = Findings_Repo::query(
			array_merge(
				$filters,
				array(
					'limit'  => $per_page,
					'offset' => ( $paged - 1 ) * $per_page,
				)
			)
		);
		self::view(
			'findings',
			array(
				'filters'  => $filters,
				'rows'     => $result['rows'],
				'total'    => $result['total'],
				'paged'    => $paged,
				'per_page' => $per_page,
			)
		);
	}

	/**
	 * File history list or diff.
	 */
	public static function render_history(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only view.
		$event_id = isset( $_GET['event'] ) ? absint( $_GET['event'] ) : 0;
		if ( $event_id ) {
			self::view( 'history-detail', History_Data::detail( $event_id ) );
			return;
		}
		$args = array(
			'event'   => isset( $_GET['event_type'] ) ? sanitize_key( wp_unslash( $_GET['event_type'] ) ) : '',
			'search'  => isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '',
			'scan_id' => isset( $_GET['scan'] ) ? absint( $_GET['scan'] ) : 0,
			'paged'   => isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1,
		);
		// phpcs:enable
		self::view( 'history', History_Data::listing( $args ) );
	}

	/**
	 * Quarantine list, or the confirmation screen for one finding.
	 */
	public static function render_quarantine(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only view selection.
		$confirm = isset( $_GET['confirm'] ) ? absint( $_GET['confirm'] ) : 0;
		Quarantine::recheck_if_public();
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only view selection.
		$bulk   = isset( $_GET['bulk'] ) ? sanitize_key( wp_unslash( $_GET['bulk'] ) ) : '';
		$folder = ! empty( $_GET['folder'] );
		// phpcs:enable
		if ( '' !== $bulk ) {
			$data = get_transient( self::bulk_key( $bulk ) );
			self::view(
				'quarantine-bulk',
				array(
					'token'        => $bulk,
					'expired'      => ! is_array( $data ),
					'component'    => is_array( $data ) ? (string) $data['component'] : '',
					'folder'       => $folder,
					'plan'         => is_array( $data ) ? self::bulk_plan( (array) $data['paths'], (string) $data['component'], $folder ) : array(),
					'availability' => Quarantine::availability(),
				)
			);
			return;
		}
		if ( $confirm ) {
			$row  = Findings_Repo::get( $confirm );
			$path = $row ? (string) $row->path : '';
			$abs  = '' !== $path ? Paths::absolute( $path ) : '';
			$ids  = '' !== $path ? Findings_Repo::ids_under( $path, false ) : array();
			$rec  = '' !== $path ? \NalO\SentinelWatch\Storage\Files_Repo::get_by_path( $path ) : null;
			self::view(
				'quarantine-confirm',
				array(
					'row'          => $row,
					'refusal'      => '' !== $path ? Quarantine::refusal( $path ) : __( 'Finding not found.', 'sentinel-watch' ),
					'availability' => Quarantine::availability(),
					'size'         => '' !== $abs && is_file( $abs ) ? (int) filesize( $abs ) : 0,
					'sha256'       => '' !== $abs && is_file( $abs ) ? (string) hash_file( 'sha256', $abs ) : '',
					'findings'     => $ids ? Findings_Repo::query(
						array(
							'ids'    => $ids,
							'status' => 'all',
							'limit'  => 50,
						)
					)['rows'] : array(),
					'extension'    => '' !== $path && Quarantine::in_extension( $path ),
					'verified'     => $rec && 'match' === (string) $rec->checksum_status,
					'host'         => '' !== $path ? \NalO\SentinelWatch\Core\Host_Files::recognise( $path ) : null,
					'single'       => '' !== $path ? \NalO\SentinelWatch\Core\Host_Files::single_only( $path ) : '',
				)
			);
			return;
		}
		self::view(
			'quarantine',
			array(
				'rows'         => array_values( array_filter( Quarantine::all( '', 500 ), static fn( $r ) => '' === (string) $r->group_id ) ),
				'groups'       => Quarantine::groups(),
				'availability' => Quarantine::availability(),
				'dir'          => (string) get_option( Quarantine::DIR_OPTION, '' ),
				'inside_root'  => Quarantine::dir_inside_root(),
			)
		);
	}

	/**
	 * Settings.
	 */
	public static function render_settings(): void {
		self::view( 'settings', array( 'settings' => Settings::all() ) );
	}
}
