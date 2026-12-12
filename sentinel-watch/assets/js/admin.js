/**
 * Sentinel Watch admin script (vanilla JS, no build step).
 * Starts scans through the internal REST API and drives batches while the dashboard is open.
 * Everything also works without JavaScript through the normal forms and WP-Cron.
 */
( function () {
	'use strict';

	var cfg = window.sntwAdmin || null;
	if ( ! cfg ) {
		return;
	}

	function request( path, method, body ) {
		return window.fetch( cfg.rest + path, {
			method: method || 'GET',
			credentials: 'same-origin',
			headers: {
				'X-WP-Nonce': cfg.nonce,
				'Content-Type': 'application/json'
			},
			body: body ? JSON.stringify( body ) : undefined
		} ).then( function ( response ) {
			return response.json().then( function ( data ) {
				return { ok: response.ok, status: response.status, data: data };
			} );
		} );
	}

	/* ---------- Scan progress ---------- */
	var box = document.querySelector( '[data-sntw-progress]' );
	var startButton = document.querySelector( '[data-sntw-start]' );
	var scanForm = document.querySelector( '[data-sntw-scan-form]' );

	function setText( selector, text ) {
		var el = box && box.querySelector( selector );
		if ( el ) {
			el.textContent = text;
		}
	}

	function showProgress( p ) {
		if ( ! box ) {
			return;
		}
		box.hidden = false;
		var pct = Math.max( 0, Math.min( 100, parseInt( p.percent, 10 ) || 0 ) );
		var bar = box.querySelector( '[data-sntw-progress-bar]' );
		if ( bar ) {
			bar.setAttribute( 'aria-valuenow', String( pct ) );
			bar.firstElementChild.style.width = pct + '%';
		}
		setText( '[data-sntw-progress-label]', ( p.phase_label || cfg.i18n.running ) + ' · ' + pct + '%' );
		if ( typeof p.files === 'number' ) {
			setText( '[data-sntw-progress-files]', p.files.toLocaleString() + ' ' + cfg.i18n.files );
		}
	}

	var failures = 0;

	function runBatches( scanId ) {
		request( '/scans/' + scanId + '/batch', 'POST' ).then( function ( res ) {
			var p = res.data || {};
			if ( p.done ) {
				showProgress( { percent: 100, phase_label: cfg.i18n.done, files: p.files } );
				window.setTimeout( function () {
					window.location.reload();
				}, 800 );
				return;
			}
			if ( ! res.ok && ! p.busy ) {
				throw new Error( p.message || 'error' );
			}
			failures = 0;
			showProgress( p );
			// A short pause keeps the server responsive for other visitors.
			window.setTimeout( function () {
				runBatches( scanId );
			}, p.busy ? 3000 : 400 );
		} ).catch( function () {
			failures++;
			if ( failures < 4 ) {
				window.setTimeout( function () {
					runBatches( scanId );
				}, 3000 * failures );
				return;
			}
			setText( '[data-sntw-progress-note]', cfg.i18n.failed );
		} );
	}

	if ( scanForm && startButton ) {
		scanForm.addEventListener( 'submit', function ( event ) {
			if ( ! window.fetch ) {
				return; // Fall back to the normal form post.
			}
			event.preventDefault();
			startButton.disabled = true;
			showProgress( { percent: 0, phase_label: cfg.i18n.starting } );
			request( '/scans', 'POST' ).then( function ( res ) {
				var p = res.data || {};
				if ( ! res.ok || ! p.scan_id ) {
					throw new Error( p.message || 'error' );
				}
				if ( p.done ) {
					showProgress( { percent: 100, phase_label: cfg.i18n.done } );
					window.location.reload();
					return;
				}
				showProgress( p );
				runBatches( p.scan_id );
			} ).catch( function ( err ) {
				setText( '[data-sntw-progress-note]', err && err.message ? err.message : cfg.i18n.failed );
				startButton.disabled = false;
			} );
		} );
	}

	// Resume driving a scan that is already running when the dashboard is opened.
	if ( box && box.getAttribute( 'data-scan-id' ) && window.fetch ) {
		runBatches( box.getAttribute( 'data-scan-id' ) );
	}

	/* ---------- Checkbox tables: select all, Shift-click ranges, select all matching ---------- */
	document.querySelectorAll( '[data-sntw-check-all]' ).forEach( function ( checkAll ) {
		var scope = checkAll.closest( 'form' ) || document;
		var boxes = function () {
			return Array.prototype.slice.call( scope.querySelectorAll( '[data-sntw-check]' ) );
		};
		var allBox = scope.querySelector( '[data-sntw-select-all-box]' );
		var allInput = scope.querySelector( '[data-sntw-all-matching]' );
		var setAllMatching = function ( on ) {
			if ( ! allInput || ! allBox ) {
				return;
			}
			allInput.value = on ? '1' : '0';
			allBox.querySelector( '[data-sntw-page-selected]' ).hidden = on;
			allBox.querySelector( '[data-sntw-all-selected]' ).hidden = ! on;
		};
		var refresh = function () {
			var list = boxes();
			var checked = list.filter( function ( cb ) {
				return cb.checked;
			} ).length;
			checkAll.checked = list.length > 0 && checked === list.length;
			checkAll.indeterminate = checked > 0 && checked < list.length;
			if ( allBox ) {
				allBox.hidden = ! checkAll.checked;
				if ( ! checkAll.checked ) {
					setAllMatching( false );
				}
			}
		};
		checkAll.addEventListener( 'change', function () {
			boxes().forEach( function ( cb ) {
				cb.checked = checkAll.checked;
			} );
			refresh();
		} );
		var last = null;
		boxes().forEach( function ( cb ) {
			cb.addEventListener( 'click', function ( event ) {
				var list = boxes();
				if ( event.shiftKey && last && last !== cb ) {
					var a = list.indexOf( last );
					var b = list.indexOf( cb );
					list.slice( Math.min( a, b ), Math.max( a, b ) + 1 ).forEach( function ( other ) {
						other.checked = cb.checked;
					} );
				}
				last = cb;
				refresh();
			} );
		} );
		if ( allBox ) {
			allBox.querySelector( '[data-sntw-select-matching]' ).addEventListener( 'click', function () {
				setAllMatching( true );
			} );
			allBox.querySelector( '[data-sntw-clear-selection]' ).addEventListener( 'click', function () {
				boxes().forEach( function ( cb ) {
					cb.checked = false;
				} );
				refresh();
			} );
		}
	} );

	document.querySelectorAll( '[data-sntw-review-form], [data-sntw-quarantine-list]' ).forEach( function ( form ) {
		form.addEventListener( 'submit', function ( event ) {
			var all = form.querySelector( '[data-sntw-all-matching]' );
			var picked = form.querySelector( '[data-sntw-check]:checked' ) || ( form.id && document.querySelector( '[data-sntw-check][form="' + form.id + '"]:checked' ) );
			if ( ( ! all || '1' !== all.value ) && ! picked ) {
				event.preventDefault();
				var count = form.querySelector( '.sntw-count' ) || document.querySelector( '.sntw-count' );
				if ( count ) {
					count.textContent = cfg.i18n.select;
				}
			}
		} );
	} );

	// Quick quarantine: the first click asks "Sure?" on the page itself, the second click does it.
	// Without JavaScript the form opens the normal confirmation screen.
	document.querySelectorAll( '[data-sntw-quick]' ).forEach( function ( form ) {
		var start = form.querySelector( '[data-sntw-quick-start]' );
		var ask = form.querySelector( '[data-sntw-quick-ask]' );
		var flag = form.querySelector( '[data-sntw-quick-confirmed]' );
		form.addEventListener( 'submit', function ( event ) {
			if ( '1' !== flag.value ) {
				event.preventDefault();
				start.hidden = true;
				ask.hidden = false;
				form.querySelector( '[data-sntw-quick-yes]' ).focus();
			}
		} );
		form.querySelector( '[data-sntw-quick-yes]' ).addEventListener( 'click', function ( event ) {
			flag.value = '1';
			event.target.disabled = true;
			form.submit();
		} );
		form.querySelector( '[data-sntw-quick-no]' ).addEventListener( 'click', function () {
			ask.hidden = true;
			start.hidden = false;
			start.focus();
		} );
	} );
}() );
