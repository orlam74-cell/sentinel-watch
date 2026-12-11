<?php
return; // Inert fixture: stops before any code below could run.
$code = file_get_contents( 'https://example.invalid/fixture.txt' );
file_put_contents( __DIR__ . '/cache-fixture.php', $code );
