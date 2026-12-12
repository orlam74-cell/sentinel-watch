<?php
/**
 * Internal REST routes for the admin screens (namespace sentinel-watch/v1).
 * Every route requires manage_options; the REST nonce (X-WP-Nonce) protects against CSRF.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Baseline;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Repair;
use NalO\SentinelWatch\Core\Scan_Runner;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * REST controller.
 */
final class Rest_Controller {

	public const NAMESPACE = 'sentinel-watch/v1';

	/**
	 * Register routes.
	 */
	public static function register_routes(): void {
		$perm = array( self::class, 'can_manage' );

		register_rest_route(
			self::NAMESPACE,
			'/scans',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'start_scan' ),
				'permission_callback' => $perm,
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/scans/(?P<id>\d+)/batch',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'run_batch' ),
				'permission_callback' => $perm,
				'args'                => array(
					'id' => array(
						'type'     => 'integer',
						'required' => true,
						'minimum'  => 1,
					),
				),
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/scans/current',
			array(
				'methods'             => \WP_REST_Server::READABLE,
				'callback'            => array( self::class, 'current' ),
				'permission_callback' => $perm,
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/findings/review',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'review' ),
				'permission_callback' => $perm,
				'args'                => array(
					'action' => array(
						'type'     => 'string',
						'enum'     => Review_Service::ACTIONS,
						'required' => true,
					),
					'scope'  => array(
						'type'    => 'string',
						'enum'    => Review_Service::SCOPES,
						'default' => 'finding',
					),
					'ids'    => array(
						'type'    => 'array',
						'items'   => array( 'type' => 'integer' ),
						'default' => array(),
					),
					'dir'    => array(
						'type'    => 'string',
						'default' => '',
					),
					'reason' => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/baseline',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'lock_baseline' ),
				'permission_callback' => $perm,
				'args'                => array(
					'reason' => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/quarantine',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'quarantine' ),
				'permission_callback' => $perm,
				'args'                => array(
					'action'  => array(
						'type'     => 'string',
						'enum'     => array( 'place', 'restore', 'delete' ),
						'required' => true,
					),
					'id'      => array(
						'type'     => 'integer',
						'required' => true,
						'minimum'  => 1,
					),
					'sha256'  => array(
						'type'    => 'string',
						'default' => '',
					),
					'confirm' => array(
						'type'    => 'boolean',
						'default' => false,
					),
					'reason'  => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
		register_rest_route(
			self::NAMESPACE,
			'/repair',
			array(
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => array( self::class, 'repair' ),
				'permission_callback' => $perm,
				'args'                => array(
					'action'  => array(
						'type'     => 'string',
						'enum'     => array( 'preview', 'salts', 'htaccess', 'restore' ),
						'required' => true,
					),
					'kind'    => array(
						'type'    => 'string',
						'enum'    => array( '', 'salts', 'htaccess' ),
						'default' => '',
					),
					'install' => array(
						'type'    => 'string',
						'default' => '',
					),
					'id'      => array(
						'type'    => 'integer',
						'default' => 0,
					),
					'sha256'  => array(
						'type'    => 'string',
						'default' => '',
					),
					'keep'    => array(
						'type'    => 'array',
						'items'   => array( 'type' => 'string' ),
						'default' => array(),
					),
					'create'  => array(
						'type'    => 'boolean',
						'default' => false,
					),
					'confirm' => array(
						'type'    => 'boolean',
						'default' => false,
					),
					'reason'  => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);
	}

	/**
	 * Repair actions. "preview" changes nothing; "salts" and "htaccess" need confirm=true and the
	 * SHA-256 of the file as it was previewed; "restore" puts a backup back.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function repair( \WP_REST_Request $request ): \WP_REST_Response {
		$action  = (string) $request['action'];
		$install = Paths::normalize( sanitize_text_field( (string) $request['install'] ) );
		$options = array(
			'keep'   => null === $request['keep'] ? null : array_map( 'sanitize_text_field', array_map( 'strval', (array) $request['keep'] ) ),
			'create' => true === $request['create'],
			'reason' => sanitize_textarea_field( (string) $request['reason'] ),
		);
		if ( 'preview' === $action ) {
			$plan = Repair::preview( (string) $request['kind'], $install, $options );
			unset( $plan['new'] );
			return new \WP_REST_Response( $plan, $plan['ok'] ? 200 : 409 );
		}
		if ( true !== $request['confirm'] ) {
			return new \WP_REST_Response(
				array(
					'ok'      => false,
					'message' => __( 'Confirmation is required.', 'sentinel-watch' ),
				),
				400
			);
		}
		if ( 'restore' === $action ) {
			$result = Repair::restore( (int) $request['id'], $options['reason'] );
		} else {
			$result = Repair::apply( $action, $install, sanitize_key( (string) $request['sha256'] ), $options );
		}
		return new \WP_REST_Response( $result, $result['ok'] ? 200 : 409 );
	}

	/**
	 * Quarantine actions. "place" takes a finding id and the SHA-256 the user confirmed;
	 * "place" and "delete" require confirm=true.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function quarantine( \WP_REST_Request $request ): \WP_REST_Response {
		$action = (string) $request['action'];
		$id     = (int) $request['id'];
		$reason = sanitize_textarea_field( (string) $request['reason'] );
		if ( in_array( $action, array( 'place', 'delete' ), true ) && true !== $request['confirm'] ) {
			return new \WP_REST_Response(
				array(
					'ok'      => false,
					'message' => __( 'Confirmation is required.', 'sentinel-watch' ),
				),
				400
			);
		}
		if ( 'place' === $action ) {
			$finding = Findings_Repo::get( $id );
			$abs     = $finding ? Paths::absolute( (string) $finding->path ) : '';
			$sha     = sanitize_key( (string) $request['sha256'] );
			if ( ! $finding || '' === $sha || ! is_file( $abs ) || ! hash_equals( $sha, (string) hash_file( 'sha256', $abs ) ) ) {
				return new \WP_REST_Response(
					array(
						'ok'      => false,
						'message' => __( 'The file changed after you opened the confirmation. Nothing was changed; check it again.', 'sentinel-watch' ),
					),
					409
				);
			}
			$result = Quarantine::place( (string) $finding->path, $reason );
		} elseif ( 'restore' === $action ) {
			$result = Quarantine::restore( $id, $reason );
		} else {
			$result = Quarantine::delete( $id, $reason );
		}
		return new \WP_REST_Response( $result, $result['ok'] ? 200 : 409 );
	}

	/**
	 * Permission check.
	 */
	public static function can_manage(): bool {
		return current_user_can( 'manage_options' );
	}

	/**
	 * POST /scans: start a scan and run the first short batch.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function start_scan( \WP_REST_Request $request ): \WP_REST_Response {
		unset( $request );
		$result = Scan_Runner::start( 'manual' );
		if ( empty( $result['ok'] ) ) {
			return new \WP_REST_Response( $result, 409 );
		}
		$progress            = Scan_Runner::run_batch( (int) $result['scan_id'], self::budget() );
		$progress['message'] = $result['message'];
		return new \WP_REST_Response( $progress, 200 );
	}

	/**
	 * POST /scans/{id}/batch: continue a scan.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function run_batch( \WP_REST_Request $request ): \WP_REST_Response {
		$progress = Scan_Runner::run_batch( (int) $request['id'], self::budget() );
		$status   = ! empty( $progress['error'] ) && empty( $progress['busy'] ) ? 404 : 200;
		return new \WP_REST_Response( $progress, $status );
	}

	/**
	 * GET /scans/current: running scan or latest scan summary.
	 */
	public static function current(): \WP_REST_Response {
		$running = Scans_Repo::running();
		if ( $running ) {
			return new \WP_REST_Response(
				array(
					'running'     => true,
					'scan_id'     => (int) $running->id,
					'phase'       => (string) $running->phase,
					'phase_label' => Scan_Runner::phase_labels()[ $running->phase ] ?? (string) $running->phase,
					'files'       => (int) $running->files_total,
				),
				200
			);
		}
		$latest = Scans_Repo::latest_finished();
		return new \WP_REST_Response(
			array(
				'running' => false,
				'scan_id' => $latest ? (int) $latest->id : 0,
				'score'   => $latest && null !== $latest->score ? (int) $latest->score : null,
			),
			200
		);
	}

	/**
	 * POST /findings/review.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function review( \WP_REST_Request $request ): \WP_REST_Response {
		$result = Review_Service::apply(
			(string) $request['action'],
			(string) $request['scope'],
			array_map( 'intval', (array) $request['ids'] ),
			(string) $request['reason'],
			(string) $request['dir']
		);
		return new \WP_REST_Response( $result, $result['ok'] ? 200 : 400 );
	}

	/**
	 * POST /baseline: lock the baseline.
	 *
	 * @param \WP_REST_Request $request Request.
	 */
	public static function lock_baseline( \WP_REST_Request $request ): \WP_REST_Response {
		$result = Baseline::lock( sanitize_textarea_field( (string) $request['reason'] ) );
		return new \WP_REST_Response( $result, $result['ok'] ? 200 : 409 );
	}

	/**
	 * Time budget for a batch inside a web request.
	 */
	private static function budget(): float {
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max <= 0 ) {
			return 15.0;
		}
		return (float) max( 3, min( 15, (int) floor( $max * 0.4 ) ) );
	}
}
