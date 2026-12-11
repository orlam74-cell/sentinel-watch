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
		add_submenu_page( self::PAGE_DASH, __( 'File history', 'sentinel-watch' ), __( 'File history', 'sentinel-watch' ), self::CAP, self::PAGE_HISTORY, array( self::class, 'render_history' ) );
		add_submenu_page( self::PAGE_DASH, __( 'Quarantine', 'sentinel-watch' ), __( 'Quarantine', 'sentinel-watch' ), self::CAP, self::PAGE_QUAR, array( self::class, 'render_quarantine' ) );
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
		return in_array( $page, array( self::PAGE_DASH, self::PAGE_FINDINGS, self::PAGE_HISTORY, self::PAGE_SETTINGS, self::PAGE_QUAR ), true );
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
		if ( $confirm ) {
			$row  = Findings_Repo::get( $confirm );
			$path = $row ? (string) $row->path : '';
			$abs  = '' !== $path ? Paths::absolute( $path ) : '';
			$ids  = '' !== $path ? Findings_Repo::ids_under( $path, false ) : array();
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
				)
			);
			return;
		}
		self::view(
			'quarantine',
			array(
				'rows'         => Quarantine::all(),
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
