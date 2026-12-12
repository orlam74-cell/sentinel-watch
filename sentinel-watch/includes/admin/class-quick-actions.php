<?php
/**
 * Recommended actions: the suspicious plugins and files to take off the website, with one
 * button and one confirmation each (or all at once), straight from the dashboard.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Quarantine;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Storage\Component_Report;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Schema;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the list and carries out the quick quarantine.
 */
final class Quick_Actions {

	/**
	 * Most items shown and handled in one go.
	 */
	public const MAX_ITEMS = 50;

	/**
	 * What to take off the website now.
	 *
	 * A plugin or theme with several warning signs, or one that hides itself, goes as a whole folder.
	 * Single files: open HIGH or CRITICAL findings that can be quarantined, are not an official
	 * WordPress.org file, are not a changed official file (reinstall those) and do not mention
	 * the hosting provider (those are for the host to confirm).
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public static function recommendations(): array {
		if ( ! Quarantine::availability()['ok'] ) {
			return array();
		}
		$items   = array();
		$folders = array();
		foreach ( (array) ( Component_Report::get()['items'] ?? array() ) as $comp ) {
			if ( ! in_array( $comp['kind'] ?? '', array( 'plugin', 'theme' ), true ) || ( empty( $comp['cluster'] ) && empty( $comp['hidden'] ) ) ) {
				continue;
			}
			$prefix = (string) $comp['prefix'];
			if ( ! Quarantine::component_folder( $prefix ) || '' !== Quarantine::folder_refusal( $prefix ) ) {
				continue;
			}
			$folders[] = $prefix;
			$items[]   = array(
				'key'      => 'd:' . $prefix,
				'path'     => $prefix,
				'folder'   => true,
				'type'     => (string) $comp['kind'],
				'name'     => '' !== (string) ( $comp['name'] ?? '' ) ? (string) $comp['name'] : basename( $prefix ),
				'install'  => (string) ( $comp['install'] ?? '' ),
				'why'      => ! empty( $comp['cluster'] ) ? __( 'Several warning signs in this plugin or theme together.', 'sentinel-watch' ) : __( 'Hidden from the plugin list or not a normal plugin.', 'sentinel-watch' ),
				'severity' => ! empty( $comp['open'][ Severity::CRITICAL ] ) ? Severity::CRITICAL : Severity::HIGH,
			);
		}

		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, path, rule_id, severity, evidence, context FROM {$table} WHERE resolved_scan_id IS NULL AND status = 'open' AND severity IN ( %s, %s ) AND path <> '' AND path NOT LIKE %s ORDER BY FIELD( severity, %s, %s ), id LIMIT 2000", Severity::CRITICAL, Severity::HIGH, $wpdb->esc_like( '/' ) . '%', Severity::CRITICAL, Severity::HIGH ) );
		$files = array();
		foreach ( $rows as $row ) {
			$path = (string) $row->path;
			if ( isset( $files[ $path ] ) ) {
				continue;
			}
			foreach ( $folders as $folder ) {
				if ( str_starts_with( $path, $folder . '/' ) ) {
					continue 2;
				}
			}
			// A changed official file is fixed by a clean reinstall, not by taking it away.
			if ( str_ends_with( (string) $row->rule_id, '.modified' ) ) {
				continue;
			}
			if ( preg_match( '/strato/i', (string) $row->evidence . ' ' . (string) $row->context ) || \NalO\SentinelWatch\Core\Host_Files::recognise( $path ) ) {
				continue;
			}
			$files[ $path ] = $row;
		}
		$records = $files ? Files_Repo::get_many( array_keys( $files ) ) : array();
		foreach ( $files as $path => $row ) {
			if ( count( $items ) >= self::MAX_ITEMS ) {
				break;
			}
			$abs = Paths::absolute( (string) $path );
			if ( ! is_file( $abs ) || '' !== Quarantine::refusal( (string) $path ) ) {
				continue;
			}
			$record = $records[ $path ] ?? null;
			if ( $record && 'match' === (string) $record->checksum_status ) {
				continue;
			}
			$items[] = array(
				'key'      => 'f:' . $path,
				'path'     => (string) $path,
				'folder'   => false,
				'type'     => 'file',
				'name'     => basename( (string) $path ),
				'install'  => '',
				'why'      => Rules::get( (string) $row->rule_id )['title'],
				'severity' => (string) $row->severity,
				// Must-use plugins and files in the main folder often come from the host: one at a time only.
				'single'   => '' !== \NalO\SentinelWatch\Core\Host_Files::single_only( (string) $path ),
				'finding'  => (int) $row->id,
			);
		}
		return array_slice( $items, 0, self::MAX_ITEMS );
	}

	/**
	 * Form: quarantine one recommended item, or all of them. Without the confirmation from the
	 * page script (no JavaScript), the normal confirmation screen opens instead.
	 */
	public static function handle(): void {
		if ( ! current_user_can( Admin::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'sentinel-watch' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'sntw_quick_quarantine' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified above.
		$keys      = isset( $_POST['items'] ) ? array_map( 'sanitize_text_field', (array) wp_unslash( $_POST['items'] ) ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized per item.
		$confirmed = isset( $_POST['confirm'] ) && '1' === $_POST['confirm'];
		// phpcs:enable
		$chosen = array();
		foreach ( array_slice( array_unique( $keys ), 0, self::MAX_ITEMS ) as $key ) {
			$item = self::resolve( (string) $key );
			if ( $item ) {
				$chosen[ $item['path'] ] = $item;
			}
		}
		$chosen = array_values( $chosen );
		if ( ! $chosen ) {
			Admin::flash( __( 'Nothing to do any more: run a new scan for an up-to-date list.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( Admin::url( Admin::PAGE_DASH ) );
			exit;
		}
		if ( ! $confirmed ) {
			Admin::start_bulk_for( array_column( $chosen, 'path' ) );
		}
		// Several at once: must-use plugins, files in the main folder and known hosting files stay.
		$held = array();
		if ( count( $chosen ) > 1 ) {
			foreach ( $chosen as $i => $item ) {
				if ( ! $item['folder'] && '' !== \NalO\SentinelWatch\Core\Host_Files::single_only( $item['path'] ) ) {
					$held[] = $item['path'];
					unset( $chosen[ $i ] );
				}
			}
			$chosen = array_values( $chosen );
		}
		if ( ! $chosen ) {
			Admin::flash( __( 'Must-use plugins and files in the main folder are quarantined one at a time: open the finding.', 'sentinel-watch' ), 'error' );
			wp_safe_redirect( Admin::url( Admin::PAGE_DASH ) );
			exit;
		}
		$moved  = 0;
		$failed = array();
		$reason = __( 'One-click action with confirmation.', 'sentinel-watch' );
		foreach ( $chosen as $item ) {
			$result = $item['folder'] ? Quarantine::place_folder( $item['path'], $reason ) : Quarantine::place( $item['path'], $reason );
			if ( $result['ok'] ) {
				++$moved;
			} else {
				$failed[] = $item['path'] . ': ' . $result['message'];
			}
		}
		if ( 1 === count( $chosen ) && $moved ) {
			$message = $result['message'];
		} else {
			/* translators: 1: items moved, 2: items that failed. */
			$message = sprintf( __( '%1$d taken off the website and kept in quarantine, %2$d failed.', 'sentinel-watch' ), $moved, count( $failed ) );
		}
		if ( $failed ) {
			$message .= ' ' . implode( ' · ', array_slice( $failed, 0, 3 ) );
		}
		if ( $held ) {
			/* translators: %d: number of files. */
			$message .= ' ' . sprintf( _n( '%d must-use plugin or file in the main folder was left in place: quarantine those one at a time.', '%d must-use plugins or files in the main folder were left in place: quarantine those one at a time.', count( $held ), 'sentinel-watch' ), count( $held ) );
		}
		Admin::flash( $message, $failed ? 'error' : 'success' );
		$back = wp_get_referer();
		wp_safe_redirect( $back && ! str_contains( $back, 'finding=' ) ? $back : Admin::url( Admin::PAGE_QUAR ) );
		exit;
	}

	/**
	 * What a form key points at: d:<folder>, f:<file> or n:<finding id>.
	 *
	 * @param string $key Key.
	 * @return array{path:string,folder:bool}|null
	 */
	private static function resolve( string $key ): ?array {
		$kind  = substr( $key, 0, 2 );
		$value = substr( $key, 2 );
		if ( 'n:' === $kind ) {
			$row = \NalO\SentinelWatch\Storage\Findings_Repo::get( absint( $value ) );
			if ( ! $row || '' === (string) $row->path || '/' === ( (string) $row->path )[0] ) {
				return null;
			}
			$value = (string) $row->path;
			$kind  = is_dir( Paths::absolute( $value ) ) ? 'd:' : 'f:';
		}
		$value = trim( Paths::normalize( $value ), '/' );
		if ( '' === $value ) {
			return null;
		}
		if ( 'd:' === $kind && Quarantine::component_folder( $value ) ) {
			return array(
				'path'   => $value,
				'folder' => true,
			);
		}
		if ( 'f:' === $kind && is_file( Paths::absolute( $value ) ) ) {
			return array(
				'path'   => $value,
				'folder' => false,
			);
		}
		return null;
	}

	/**
	 * A quarantine button that asks "Sure?" on the page itself before it acts.
	 *
	 * @param string[] $keys          Item keys (d:, f: or n:).
	 * @param string   $label         Button text.
	 * @param string   $confirm_label Text of the confirming button.
	 * @param bool     $primary       Primary button.
	 */
	public static function render_form( array $keys, string $label, string $confirm_label, bool $primary ): void {
		?>
		<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-quick" data-sntw-quick>
			<input type="hidden" name="action" value="sntw_quick_quarantine">
			<input type="hidden" name="confirm" value="" data-sntw-quick-confirmed>
			<?php foreach ( $keys as $sntw_key ) : ?>
				<input type="hidden" name="items[]" value="<?php echo esc_attr( $sntw_key ); ?>">
			<?php endforeach; ?>
			<?php wp_nonce_field( 'sntw_quick_quarantine' ); ?>
			<button type="submit" class="button <?php echo $primary ? 'button-primary' : ''; ?>" data-sntw-quick-start><?php echo esc_html( $label ); ?></button>
			<span class="sntw-quick-confirm" data-sntw-quick-ask hidden>
				<strong><?php esc_html_e( 'Sure?', 'sentinel-watch' ); ?></strong>
				<button type="button" class="button button-primary" data-sntw-quick-yes><?php echo esc_html( $confirm_label ); ?></button>
				<button type="button" class="button-link" data-sntw-quick-no><?php esc_html_e( 'Cancel', 'sentinel-watch' ); ?></button>
			</span>
		</form>
		<?php
	}
}
