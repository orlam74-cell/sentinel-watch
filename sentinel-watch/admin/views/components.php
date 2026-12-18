<?php
/**
 * Plugins and themes: one verdict per component, grouped per component or per publisher.
 *
 * @package NalO\SentinelWatch
 *
 * @var array<string,mixed> $sntw View data.
 */

use NalO\SentinelWatch\Admin\Admin;
use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Storage\Component_Report;

defined( 'ABSPATH' ) || exit;

$sntw_items    = (array) $sntw['report']['items'];
$sntw_labels   = Component_Report::verdict_labels();
$sntw_kinds    = array(
	'plugin'    => __( 'Plugin', 'sentinel-watch' ),
	'theme'     => __( 'Theme', 'sentinel-watch' ),
	'mu-plugin' => __( 'Must-use plugins', 'sentinel-watch' ),
);
$sntw_summary  = Component_Report::summary();
$sntw_verdict  = (string) $sntw['verdict'];
$sntw_filtered = (array) $sntw['filtered'];

$sntw_items = array_filter(
	$sntw_items,
	static function ( $item ) use ( $sntw_verdict ) {
		if ( '' === $sntw_verdict ) {
			return true;
		}
		if ( 'cluster' === $sntw_verdict || 'hidden' === $sntw_verdict ) {
			return ! empty( $item[ $sntw_verdict ] );
		}
		return $item['verdict'] === $sntw_verdict;
	}
);

$sntw_groups = array();
if ( 'publisher' === $sntw['group'] ) {
	foreach ( $sntw_items as $sntw_prefix => $sntw_item ) {
		$sntw_author                   = '' !== $sntw_item['author'] ? $sntw_item['author'] : __( 'No publisher in the header', 'sentinel-watch' );
		$sntw_groups[ $sntw_author ][] = $sntw_item;
	}
	uksort( $sntw_groups, 'strnatcasecmp' );
} else {
	$sntw_groups[''] = array_values( $sntw_items );
}

$sntw_url = static function ( array $args ) use ( $sntw ): string {
	return Admin::url(
		Admin::PAGE_COMPS,
		array_filter(
			array_merge(
				array(
					'group'   => 'publisher' === $sntw['group'] ? 'publisher' : '',
					'verdict' => (string) $sntw['verdict'],
				),
				$args
			)
		)
	);
};

$sntw_icon = static function ( array $item ): string {
	if ( Component_Report::OFFICIAL === $item['verdict'] ) {
		return 'check';
	}
	return Component_Report::MODIFIED === $item['verdict'] ? 'alert' : 'info';
};

$sntw_open_text = static function ( array $item ): string {
	$parts = array();
	foreach ( Severity::all() as $sntw_sev ) {
		$sntw_n = (int) ( $item['open'][ $sntw_sev ] ?? 0 );
		if ( $sntw_n > 0 ) {
			$parts[] = $sntw_n . ' ' . Severity::label( $sntw_sev );
		}
	}
	return $parts ? implode( ' · ', $parts ) : __( 'None', 'sentinel-watch' );
};

Ui::out( Ui::header( __( 'Plugins and themes', 'sentinel-watch' ), __( 'One verdict per plugin and theme: does it match the official version, where does it differ, and what is the best next step.', 'sentinel-watch' ) ) );
?>

<?php if ( ! $sntw['report']['scan_id'] ) : ?>
	<section class="sntw-card"><p class="sntw-muted"><?php esc_html_e( 'Run a scan to see the verdict per plugin and theme.', 'sentinel-watch' ); ?></p></section>
	<?php
	return;
endif;
?>

<nav class="sntw-status-views" aria-label="<?php esc_attr_e( 'Filter by verdict', 'sentinel-watch' ); ?>">
	<ul>
		<?php
		$sntw_views = array(
			''                             => array( __( 'All', 'sentinel-watch' ), count( (array) $sntw['report']['items'] ) ),
			'cluster'                      => array( __( 'Several warning signs', 'sentinel-watch' ), $sntw_summary['cluster'] ),
			'hidden'                       => array( __( 'Hidden or not listed', 'sentinel-watch' ), $sntw_summary['hidden'] ),
			Component_Report::MODIFIED     => array( __( 'Differs from the official version', 'sentinel-watch' ), $sntw_summary[ Component_Report::MODIFIED ] ),
			Component_Report::UNVERIFIABLE => array( __( 'Cannot be checked', 'sentinel-watch' ), $sntw_summary[ Component_Report::UNVERIFIABLE ] ),
			Component_Report::OFFICIAL     => array( __( 'Matches the official version', 'sentinel-watch' ), $sntw_summary[ Component_Report::OFFICIAL ] ),
		);
		foreach ( $sntw_views as $sntw_key => $sntw_view ) :
			?>
			<li><a href="<?php echo esc_url( $sntw_url( array( 'verdict' => $sntw_key ) ) ); ?>"<?php echo $sntw_verdict === $sntw_key ? ' aria-current="page" class="current"' : ''; ?>><?php echo esc_html( $sntw_view[0] ); ?> <span class="count">(<?php echo esc_html( number_format_i18n( (int) $sntw_view[1] ) ); ?>)</span></a></li>
		<?php endforeach; ?>
	</ul>
</nav>

<p class="sntw-muted">
	<?php
	if ( 'publisher' === $sntw['group'] ) {
		echo '<a href="' . esc_url( $sntw_url( array( 'group' => '' ) ) ) . '">' . esc_html__( 'Show as one list', 'sentinel-watch' ) . '</a>';
	} else {
		echo '<a href="' . esc_url( $sntw_url( array( 'group' => 'publisher' ) ) ) . '">' . esc_html__( 'Group by publisher', 'sentinel-watch' ) . '</a>';
	}
	?>
	· <?php esc_html_e( 'The publisher name comes from the plugin header and can be made up. The verdict is based only on the official checksums and the baseline, never on the name.', 'sentinel-watch' ); ?>
</p>

<?php if ( ! $sntw_items ) : ?>
	<section class="sntw-card"><p class="sntw-muted"><?php esc_html_e( 'No plugins or themes match this filter.', 'sentinel-watch' ); ?></p></section>
<?php endif; ?>

<?php foreach ( $sntw_groups as $sntw_group => $sntw_list ) : ?>
<section class="sntw-card sntw-components">
	<?php if ( '' !== $sntw_group ) : ?>
		<?php
		$sntw_diff = count(
			array_filter(
				$sntw_list,
				static function ( $item ) {
					return Component_Report::OFFICIAL !== $item['verdict'];
				}
			)
		);
		?>
		<h2 class="sntw-card-title">
			<?php
			echo esc_html(
				sprintf(
					/* translators: 1: publisher, 2: number of components, 3: number that do not match the official version. */
					_n( '%1$s: %2$d component, %3$d not confirmed as official', '%1$s: %2$d components, %3$d not confirmed as official', count( $sntw_list ), 'sentinel-watch' ),
					$sntw_group,
					count( $sntw_list ),
					$sntw_diff
				)
			);
			?>
		</h2>
	<?php endif; ?>
	<div class="sntw-table-wrap">
	<table class="sntw-table sntw-table-components">
		<caption class="screen-reader-text"><?php esc_html_e( 'Plugins and themes', 'sentinel-watch' ); ?></caption>
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'Plugin or theme', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Verdict', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Open findings', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Advice', 'sentinel-watch' ); ?></th>
			</tr>
		</thead>
		<tbody>
		<?php foreach ( $sntw_list as $sntw_item ) : ?>
			<tr data-sntw-component="<?php echo esc_attr( $sntw_item['prefix'] ); ?>">
				<td>
					<strong><?php echo esc_html( $sntw_item['name'] ); ?></strong>
					<?php if ( '' !== $sntw_item['version'] ) : ?>
						<span class="sntw-muted"><?php echo esc_html( $sntw_item['version'] ); ?></span>
					<?php endif; ?>
					<br><span class="sntw-muted"><?php echo esc_html( ( $sntw_kinds[ $sntw_item['kind'] ] ?? '' ) . ( '' !== $sntw_item['author'] ? ' · ' . $sntw_item['author'] : '' ) ); ?></span>
					<br><code><?php echo esc_html( $sntw_item['prefix'] . '/' ); ?></code>
					<?php if ( '' !== $sntw_item['install'] ) : ?>
						<br><span class="sntw-muted">
						<?php
						/* translators: %s: folder of another WordPress installation. */
						echo esc_html( sprintf( __( 'copy in %s', 'sentinel-watch' ), $sntw_item['install'] . '/' ) );
						?>
						</span>
					<?php endif; ?>
				</td>
				<td>
					<span class="sntw-verdict sntw-verdict-<?php echo esc_attr( $sntw_item['verdict'] ); ?>"><?php Ui::out( Ui::icon( $sntw_icon( $sntw_item ) ) ); ?><span><?php echo esc_html( $sntw_labels[ $sntw_item['verdict'] ] ?? $sntw_item['verdict'] ); ?></span></span>
					<?php if ( ! empty( $sntw_item['cluster'] ) ) : ?>
						<br><span class="sntw-verdict sntw-verdict-cluster"><?php Ui::out( Ui::icon( 'critical' ) ); ?><span><?php esc_html_e( 'Several warning signs together', 'sentinel-watch' ); ?></span></span>
					<?php endif; ?>
					<?php if ( ! empty( $sntw_item['hidden'] ) ) : ?>
						<br><span class="sntw-verdict sntw-verdict-hidden"><?php Ui::out( Ui::icon( 'alert' ) ); ?><span><?php esc_html_e( 'Hidden or not in the plugin list', 'sentinel-watch' ); ?></span></span>
					<?php endif; ?>
					<?php if ( Component_Report::MODIFIED === $sntw_item['verdict'] ) : ?>
						<p class="sntw-muted">
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: modified files, 2: added files, 3: missing files. */
								__( '%1$d modified, %2$d added, %3$d missing', 'sentinel-watch' ),
								(int) $sntw_item['mismatch'],
								(int) $sntw_item['extra'],
								(int) $sntw_item['missing']
							)
						);
						?>
						</p>
					<?php elseif ( Component_Report::UNVERIFIABLE === $sntw_item['verdict'] ) : ?>
						<p class="sntw-muted"><?php echo esc_html( Component_Report::reason_text( (string) $sntw_item['reason'] ) ); ?></p>
					<?php else : ?>
						<p class="sntw-muted">
						<?php
						/* translators: %d: number of files. */
						echo esc_html( sprintf( _n( '%d file compared', '%d files compared', (int) $sntw_item['files'], 'sentinel-watch' ), (int) $sntw_item['files'] ) );
						?>
						</p>
					<?php endif; ?>
					<?php
					$sntw_vr = '' === (string) $sntw_item['install'] && in_array( $sntw_item['kind'], array( 'plugin', 'theme' ), true ) ? \NalO\SentinelWatch\Scanners\Vulns_Scanner::analyze( (string) $sntw_item['kind'], strtolower( basename( (string) $sntw_item['prefix'] ) ), (string) $sntw_item['version'] ) : array( 'vulns' => array() );
					if ( $sntw_vr['vulns'] ) :
						?>
						<br><span class="sntw-verdict sntw-verdict-hidden"><?php Ui::out( Ui::icon( 'alert' ) ); ?><span>
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: number of vulnerabilities, 2: severity. */
								_n( '%1$d known vulnerability (%2$s)', '%1$d known vulnerabilities (worst: %2$s)', count( $sntw_vr['vulns'] ), 'sentinel-watch' ),
								count( $sntw_vr['vulns'] ),
								\NalO\SentinelWatch\Core\Severity::label( (string) $sntw_vr['severity'] )
							)
						);
						?>
						</span></span>
					<?php endif; ?>
					<?php if ( ! empty( $sntw_item['lookalike'] ) ) : ?>
						<p class="sntw-muted"><?php esc_html_e( 'Uses the publisher name of a plugin that was verified with WordPress.org, but this one could not be checked. Make sure it really comes from that publisher.', 'sentinel-watch' ); ?></p>
					<?php endif; ?>
				</td>
				<td>
					<?php echo esc_html( $sntw_open_text( $sntw_item ) ); ?>
					<?php if ( isset( $sntw_filtered[ $sntw_item['prefix'] ] ) ) : ?>
						<br><a href="<?php echo esc_url( Admin::url( Admin::PAGE_FINDINGS, array( 'component' => $sntw_item['prefix'] ) ) ); ?>"><?php esc_html_e( 'Show findings', 'sentinel-watch' ); ?></a>
					<?php endif; ?>
				</td>
				<td class="sntw-advice">
					<?php if ( ! empty( $sntw_item['cluster'] ) ) : ?>
						<p><strong><?php esc_html_e( 'Treat this component as compromised until you have checked it.', 'sentinel-watch' ); ?></strong></p>
					<?php endif; ?>
					<?php if ( ! empty( $sntw_item['hidden'] ) ) : ?>
						<p><?php esc_html_e( 'If you do not know this plugin, move it to quarantine and change all passwords.', 'sentinel-watch' ); ?></p>
					<?php endif; ?>
					<?php if ( in_array( $sntw_item['kind'], array( 'plugin', 'theme' ), true ) && ( ! empty( $sntw_item['cluster'] ) || ! empty( $sntw_item['hidden'] ) || array_sum( (array) $sntw_item['open'] ) > 0 ) && \NalO\SentinelWatch\Core\Quarantine::component_folder( (string) $sntw_item['prefix'] ) ) : ?>
						<?php \NalO\SentinelWatch\Admin\Quick_Actions::render_form( array( 'd:' . (string) $sntw_item['prefix'] ), 'theme' === $sntw_item['kind'] ? __( 'Move the whole theme to quarantine', 'sentinel-watch' ) : __( 'Move the whole plugin to quarantine', 'sentinel-watch' ), __( 'Yes, move to quarantine', 'sentinel-watch' ), ! empty( $sntw_item['cluster'] ) || ! empty( $sntw_item['hidden'] ) ); ?>
					<?php endif; ?>
					<?php if ( Component_Report::MODIFIED === $sntw_item['verdict'] ) : ?>
						<ol>
							<?php if ( (int) $sntw_item['extra'] > 0 ) : ?>
								<li>
									<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="sntw-inline-form">
										<input type="hidden" name="action" value="sntw_component_added">
										<input type="hidden" name="component" value="<?php echo esc_attr( $sntw_item['prefix'] ); ?>">
										<?php wp_nonce_field( 'sntw_component_added' ); ?>
										<button type="submit" class="button">
										<?php
										/* translators: %d: number of files. */
										echo esc_html( sprintf( _n( 'Move the %d added file to quarantine…', 'Move the %d added files to quarantine…', (int) $sntw_item['extra'], 'sentinel-watch' ), (int) $sntw_item['extra'] ) );
										?>
										</button>
									</form>
								</li>
							<?php endif; ?>
							<li>
							<?php
							echo esc_html(
								sprintf(
									/* translators: %s: version. */
									__( 'Reinstall a clean copy of version %s: delete the plugin under Plugins and install it again, or run the command below.', 'sentinel-watch' ),
									'' !== $sntw_item['version'] ? $sntw_item['version'] : '?'
								)
							);
							?>
							<br><code><?php echo esc_html( 'wp plugin install ' . $sntw_item['slug'] . ( '' !== $sntw_item['version'] ? ' --version=' . $sntw_item['version'] : '' ) . ' --force' . ( '' !== $sntw_item['install'] ? ' --path=' . $sntw_item['install'] : '' ) ); ?></code>
							</li>
							<li><?php esc_html_e( 'Run a new scan. The verdict should then be "Matches the official version".', 'sentinel-watch' ); ?></li>
						</ol>
					<?php elseif ( Component_Report::UNVERIFIABLE === $sntw_item['verdict'] && 'mu-plugin' !== $sntw_item['kind'] && ( ! empty( $sntw_item['cluster'] ) || array_sum( (array) $sntw_item['open'] ) > 0 ) ) : ?>
						<p><?php esc_html_e( 'Download a fresh copy of the same version from the vendor and replace the folder. Compare first with File history to see which files changed.', 'sentinel-watch' ); ?></p>
					<?php elseif ( Component_Report::OFFICIAL === $sntw_item['verdict'] && empty( $sntw_item['hidden'] ) ) : ?>
						<p class="sntw-muted"><?php esc_html_e( 'No action needed.', 'sentinel-watch' ); ?></p>
					<?php elseif ( 'mu-plugin' === $sntw_item['kind'] ) : ?>
						<p><?php esc_html_e( 'Must-use plugins run on every page. Check that you know every file in this folder.', 'sentinel-watch' ); ?></p>
					<?php else : ?>
						<p class="sntw-muted"><?php esc_html_e( 'No open findings. Changes are tracked with the baseline.', 'sentinel-watch' ); ?></p>
					<?php endif; ?>
				</td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	</div>
</section>
<?php endforeach; ?>

<p class="sntw-muted">
<?php
if ( $sntw['scan'] ) {
	/* translators: %s: date and time. */
	echo esc_html( sprintf( __( 'Based on the scan of %s.', 'sentinel-watch' ), Ui::date( (string) $sntw['scan']->finished_at ) ) );
}
?>
</p>
