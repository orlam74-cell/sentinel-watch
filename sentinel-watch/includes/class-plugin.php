<?php
/**
 * Plugin bootstrap: activation, deactivation and wiring of all components.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch;

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Rest_Controller;
use NalO\SentinelWatch\Cli\Cli;
use NalO\SentinelWatch\Core\Hardening;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Core\Scheduler;
use NalO\SentinelWatch\Core\Updater;
use NalO\SentinelWatch\Core\Updates_Tracker;
use NalO\SentinelWatch\Storage\Schema;

defined( 'ABSPATH' ) || exit;

/**
 * Plugin.
 */
final class Plugin {

	/**
	 * Booted flag.
	 *
	 * @var bool
	 */
	private static bool $booted = false;

	/**
	 * Wire everything up (plugins_loaded).
	 */
	public static function boot(): void {
		if ( self::$booted ) {
			return;
		}
		self::$booted = true;

		add_action( 'init', array( self::class, 'load_textdomain' ) );

		if ( is_multisite() ) {
			// Multisite is not supported in v0.1: show a notice and do nothing else.
			add_action( 'admin_notices', array( self::class, 'multisite_notice' ) );
			add_action( 'network_admin_notices', array( self::class, 'multisite_notice' ) );
			return;
		}

		Schema::maybe_upgrade();
		Scan_Runner::after_update();
		Scheduler::register();
		Updates_Tracker::register();
		Updater::register();
		Hardening::register();

		add_action( 'rest_api_init', array( Rest_Controller::class, 'register_routes' ) );

		if ( is_admin() ) {
			Admin::register();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Cli::register();
		}
	}

	/**
	 * Load bundled translations.
	 */
	public static function load_textdomain(): void {
		load_plugin_textdomain( 'sentinel-watch', false, dirname( plugin_basename( SNTW_FILE ) ) . '/languages' );
	}

	/**
	 * Activation: refuse multisite, create tables, schedule events.
	 *
	 * @param bool $network_wide Network activation.
	 */
	public static function activate( $network_wide = false ): void {
		if ( is_multisite() ) {
			load_plugin_textdomain( 'sentinel-watch', false, dirname( plugin_basename( SNTW_FILE ) ) . '/languages' );
			if ( $network_wide ) {
				/* translators: %s: product name. */
				$message = __( '%s does not support WordPress Multisite yet. Network activation was refused.', 'sentinel-watch' );
			} else {
				/* translators: %s: product name. */
				$message = __( '%s does not support WordPress Multisite yet. The plugin was not activated.', 'sentinel-watch' );
			}
			wp_die(
				esc_html( sprintf( $message, SNTW_PRODUCT_NAME ) ),
				esc_html( SNTW_PRODUCT_NAME ),
				array(
					'response'  => 200,
					'back_link' => true,
				)
			);
		}
		Schema::install();
		if ( false === get_option( \NalO\SentinelWatch\Core\Settings::OPTION ) ) {
			add_option( \NalO\SentinelWatch\Core\Settings::OPTION, \NalO\SentinelWatch\Core\Settings::defaults(), '', false );
		}
		Scheduler::reschedule();
		update_option( 'sntw_activated_at', time(), false );
	}

	/**
	 * Deactivation: remove cron events, keep all data.
	 */
	public static function deactivate(): void {
		Scheduler::clear_all();
		delete_option( \NalO\SentinelWatch\Core\Lock::BATCH_LOCK );
	}

	/**
	 * Notice shown on multisite.
	 */
	public static function multisite_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		printf(
			'<div class="notice notice-error"><p>%s</p></div>',
			esc_html(
				sprintf(
					/* translators: %s: product name. */
					__( '%s does not support WordPress Multisite yet and is inactive on this network. Please deactivate it.', 'sentinel-watch' ),
					SNTW_PRODUCT_NAME
				)
			)
		);
	}
}
