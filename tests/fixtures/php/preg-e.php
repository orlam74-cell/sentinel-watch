<?php
return; // Inert fixture: stops before any code below could run.
echo preg_replace( '/.*/e', 'strtoupper("x")', 'fixture' );
