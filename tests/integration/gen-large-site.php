<?php
// Generates a large, harmless file tree for performance tests: php gen-large-site.php <wp-root> <php-files> <media-files>
$root  = rtrim( $argv[1], '/' );
$php_n = (int) $argv[2];
$img_n = (int) $argv[3];
mt_srand( 42 );
$template = file_get_contents( __DIR__ . '/../fixtures/php/clean-legit.php' );
for ( $i = 0; $i < $php_n; $i++ ) {
	$plugin = sprintf( '%s/wp-content/plugins/perf-plugin-%02d/includes/sub-%02d', $root, $i % 40, intdiv( $i, 40 ) % 25 );
	@mkdir( $plugin, 0755, true );
	$code = str_replace( 'sw_fixture_render', 'perf_fn_' . $i, $template ) . "\n// " . str_repeat( 'filler ', mt_rand( 20, 300 ) ) . "\n";
	file_put_contents( "$plugin/class-perf-$i.php", $code );
}
for ( $i = 0; $i < $img_n; $i++ ) {
	$dir = sprintf( '%s/wp-content/uploads/%d/%02d', $root, 2020 + $i % 6, 1 + $i % 12 );
	@mkdir( $dir, 0755, true );
	file_put_contents( "$dir/photo-$i.jpg", "\xFF\xD8\xFF\xE0" . random_bytes( mt_rand( 2000, 40000 ) ) );
}
echo "generated $php_n php + $img_n media files\n";
