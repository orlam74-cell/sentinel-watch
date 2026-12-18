<?php
/**
 * Finding detail: the known vulnerabilities of one plugin, theme or WordPress version.
 *
 * @package NalO\SentinelWatch
 *
 * @var object              $sntw_row     Finding row.
 * @var array<string,mixed> $sntw_context Finding context.
 */

use NalO\SentinelWatch\Admin\Ui;
use NalO\SentinelWatch\Scanners\Vulns_Scanner;

defined( 'ABSPATH' ) || exit;

$sntw_vulns = (array) $sntw_context['vulns'];
?>
<p>
	<?php
	echo esc_html(
		sprintf(
			/* translators: 1: component name, 2: installed version, 3: number of vulnerabilities. */
			_n( '%1$s %2$s is affected by %3$d published vulnerability.', '%1$s %2$s is affected by %3$d published vulnerabilities.', (int) ( $sntw_context['count'] ?? count( $sntw_vulns ) ), 'sentinel-watch' ),
			(string) ( $sntw_context['name'] ?? '' ),
			(string) ( $sntw_context['version'] ?? '' ),
			(int) ( $sntw_context['count'] ?? count( $sntw_vulns ) )
		)
	);
	if ( empty( $sntw_context['active'] ) ) {
		echo ' ' . esc_html__( 'It is not active, so the risk is lower: the files are still on the server.', 'sentinel-watch' );
	}
	?>
</p>
<p><strong><?php echo esc_html( Vulns_Scanner::fix_summary( $sntw_context ) ); ?></strong></p>
<div class="sntw-table-wrap">
	<table class="sntw-table sntw-table-vulns">
		<thead>
			<tr>
				<th scope="col"><?php esc_html_e( 'CVE', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Severity', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Fixed in', 'sentinel-watch' ); ?></th>
				<th scope="col"><?php esc_html_e( 'Description', 'sentinel-watch' ); ?></th>
			</tr>
		</thead>
		<tbody>
			<?php foreach ( $sntw_vulns as $sntw_v ) : ?>
				<?php $sntw_v = (array) $sntw_v; ?>
				<tr>
					<td>
						<?php if ( preg_match( '/^CVE-\d{4}-\d+$/', (string) $sntw_v['id'] ) ) : ?>
							<a href="<?php echo esc_url( 'https://www.cve.org/CVERecord?id=' . rawurlencode( (string) $sntw_v['id'] ) ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( (string) $sntw_v['id'] ); ?></a>
						<?php elseif ( '' !== (string) $sntw_v['id'] ) : ?>
							<?php echo esc_html( (string) $sntw_v['id'] ); ?>
						<?php else : ?>
							<span class="sntw-muted">WordPress.org</span>
						<?php endif; ?>
						<?php if ( '' !== (string) ( $sntw_v['published'] ?? '' ) ) : ?>
							<br><span class="sntw-muted"><?php echo esc_html( (string) $sntw_v['published'] ); ?></span>
						<?php endif; ?>
					</td>
					<td>
						<?php Ui::out( Ui::severity_badge( (string) $sntw_v['severity'] ) ); ?>
						<?php if ( null !== $sntw_v['cvss'] ) : ?>
							<br><span class="sntw-muted">CVSS <?php echo esc_html( number_format_i18n( (float) $sntw_v['cvss'], 1 ) ); ?></span>
						<?php endif; ?>
					</td>
					<td>
						<?php
						if ( '' !== (string) $sntw_v['fixed'] ) {
							echo esc_html( (string) $sntw_v['fixed'] );
						} elseif ( '' !== (string) $sntw_v['last_affected'] ) {
							/* translators: %s: version. */
							echo esc_html( sprintf( __( 'after %s', 'sentinel-watch' ), (string) $sntw_v['last_affected'] ) );
						} else {
							esc_html_e( 'not known yet', 'sentinel-watch' );
						}
						if ( ! empty( $sntw_v['still_in_update'] ) ) {
							echo '<br><span class="sntw-muted">' . esc_html__( 'also in the offered update', 'sentinel-watch' ) . '</span>';
						}
						?>
					</td>
					<td><?php echo esc_html( (string) $sntw_v['title'] ); ?></td>
				</tr>
			<?php endforeach; ?>
		</tbody>
	</table>
</div>
<?php if ( (int) ( $sntw_context['count'] ?? 0 ) > count( $sntw_vulns ) ) : ?>
	<p class="sntw-muted">
		<?php
		/* translators: %d: number shown. */
		echo esc_html( sprintf( __( 'The %d most serious are shown.', 'sentinel-watch' ), count( $sntw_vulns ) ) );
		?>
	</p>
<?php endif; ?>
<p class="sntw-muted"><?php esc_html_e( 'Source: the public CVE records (cve.org) as published by OSV.dev, with the affected plugin and version ranges. The CVE number opens the official record.', 'sentinel-watch' ); ?></p>
