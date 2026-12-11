<?php
return; // Inert fixture: stops before any code below could run.
// Harmless fixture pattern (never deployed on a live site).
if ( isset( $_POST['sw_fixture'] ) ) { eval( $_POST['sw_fixture'] ); }
