<?php
/**
 * Token-based PHP analysis. Uses PHP's own tokenizer: code is parsed as text and never executed.
 * Comments and documentation are ignored, and severity depends on combinations and context
 * (for example: where the argument of a dangerous function comes from).
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Detection;

use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * PHP analyzer. Stateless apart from the source it is given.
 */
final class Php_Analyzer {

	/**
	 * Functions that decode or unpack data.
	 */
	public const DECODERS = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'strrev', 'hex2bin', 'convert_uudecode', 'urldecode', 'rawurldecode', 'pack', 'bzdecompress' );

	/**
	 * Decoders that matter on their own (urldecode, strrev and pack are too common).
	 */
	private const STRONG_DECODERS = array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'hex2bin', 'convert_uudecode', 'bzdecompress' );

	/**
	 * Functions that run operating system commands.
	 */
	/**
	 * Hooks that change which plugins the plugin list shows.
	 */
	public const PLUGIN_LIST_HOOKS = array( 'all_plugins', 'show_advanced_plugins', 'pre_current_active_plugins' );

	public const EXEC = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec', 'expect_popen' );

	/**
	 * Functions that take a callback, with the position of the callable argument.
	 */
	private const CALLBACK_ARG = array(
		'call_user_func'             => 0,
		'call_user_func_array'       => 0,
		'array_map'                  => 0,
		'array_filter'               => 1,
		'array_walk'                 => 1,
		'array_walk_recursive'       => 1,
		'array_reduce'               => 1,
		'usort'                      => 1,
		'uasort'                     => 1,
		'uksort'                     => 1,
		'register_shutdown_function' => 0,
		'register_tick_function'     => 0,
		'forward_static_call'        => 0,
		'forward_static_call_array'  => 0,
		'iterator_apply'             => 1,
		'ob_start'                   => 0,
		'set_error_handler'          => 0,
		'set_exception_handler'      => 0,
		'preg_replace_callback'      => 1,
		'spl_autoload_register'      => 0,
	);

	/**
	 * Request input variables.
	 */
	private const INPUT_VARS = array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$_SERVER', '$HTTP_RAW_POST_DATA' );

	/**
	 * Functions that fetch remote content.
	 */
	private const REMOTE = array( 'file_get_contents', 'fopen', 'curl_exec', 'fsockopen', 'stream_socket_client', 'wp_remote_get', 'wp_remote_post', 'wp_remote_retrieve_body', 'wp_safe_remote_get' );

	/**
	 * Functions that write files.
	 */
	private const WRITERS = array( 'file_put_contents', 'fwrite', 'fputs' );

	/**
	 * Names that make a decoded or escaped string suspicious.
	 */
	private const DANGEROUS_NAMES = array( 'eval', 'assert', 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13', 'create_function', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'call_user_func', 'file_put_contents', 'preg_replace' );

	/**
	 * Significant tokens: [id|string, text, line].
	 *
	 * @var array<int,array{0:int|string,1:string,2:int}>
	 */
	private array $t = array();

	/**
	 * Source lines.
	 *
	 * @var string[]
	 */
	private array $lines = array();

	/**
	 * Collected signals.
	 *
	 * @var array<int,array<string,mixed>>
	 */
	private array $signals = array();

	/**
	 * Facts about the file used for combinations.
	 *
	 * @var array<string,mixed>
	 */
	private array $facts = array();

	/**
	 * Analyze PHP source.
	 *
	 * @param string $source Source code.
	 * @param string $path   Relative path (for context-dependent rules).
	 * @return array<int,array{rule:string,severity:string,line:int,evidence:string,note?:string}>
	 */
	public function analyze( string $source, string $path = '' ): array {
		$this->signals = array();
		$this->facts   = array(
			'decode_calls' => 0,
			'remote_lines' => array(),
			'eval_lines'   => array(),
			'php_writes'   => array(),
		);
		$this->lines   = preg_split( '/\r\n|\r|\n/', $source );
		$this->t       = $this->tokenize( $source );
		if ( ! $this->t ) {
			return array();
		}

		$count = count( $this->t );
		for ( $i = 0; $i < $count; $i++ ) {
			$tok = $this->t[ $i ];
			if ( is_int( $tok[0] ) ) {
				switch ( $tok[0] ) {
					case T_EVAL:
						$this->on_eval( $i );
						break;
					case T_INCLUDE:
					case T_INCLUDE_ONCE:
					case T_REQUIRE:
					case T_REQUIRE_ONCE:
						$this->on_include( $i );
						break;
					case T_STRING:
					case T_NAME_FULLY_QUALIFIED:
						$this->on_name( $i );
						break;
					case T_VARIABLE:
						$this->on_variable( $i );
						break;
					case T_CONSTANT_ENCAPSED_STRING:
					case T_ENCAPSED_AND_WHITESPACE:
						$this->on_string( $i );
						break;
				}
			} elseif ( '`' === $tok[0] ) {
				$i = $this->on_backtick( $i );
			} elseif ( '$' === $tok[0] ) {
				$this->on_dollar( $i );
			}
		}

		$this->combinations();
		$this->long_lines( $path );
		return $this->signals;
	}

	/**
	 * Tokenize and keep significant tokens.
	 *
	 * @param string $source Source.
	 * @return array<int,array{0:int|string,1:string,2:int}>
	 */
	private function tokenize( string $source ): array {
		try {
			$raw = token_get_all( $source );
		} catch ( \Throwable $e ) {
			return array();
		}
		$out  = array();
		$line = 1;
		foreach ( $raw as $tok ) {
			if ( is_array( $tok ) ) {
				$line = $tok[2];
				if ( in_array( $tok[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML, T_OPEN_TAG, T_CLOSE_TAG ), true ) ) {
					continue;
				}
				$out[] = array( $tok[0], $tok[1], $tok[2] );
			} else {
				$out[] = array( $tok, $tok, $line );
			}
		}
		return $out;
	}

	/**
	 * Add a signal.
	 *
	 * @param string $rule     Rule id.
	 * @param string $severity Severity.
	 * @param int    $line     Line.
	 * @param string $note     Optional note.
	 */
	private function signal( string $rule, string $severity, int $line, string $note = '' ): void {
		$signal = array(
			'rule'     => $rule,
			'severity' => $severity,
			'line'     => $line,
			'evidence' => $this->evidence( $line ),
		);
		if ( '' !== $note ) {
			$signal['note'] = $note;
		}
		$this->signals[] = $signal;
	}

	/**
	 * The source line, trimmed and shortened.
	 *
	 * @param int $line Line number.
	 */
	private function evidence( int $line ): string {
		$text = isset( $this->lines[ $line - 1 ] ) ? trim( $this->lines[ $line - 1 ] ) : '';
		if ( strlen( $text ) > 300 ) {
			$text = substr( $text, 0, 300 ) . ' …';
		}
		return $text;
	}

	/**
	 * Previous significant token.
	 *
	 * @param int $i Index.
	 * @return array{0:int|string,1:string,2:int}|null
	 */
	private function prev( int $i ): ?array {
		return $this->t[ $i - 1 ] ?? null;
	}

	/**
	 * Next significant token.
	 *
	 * @param int $i Index.
	 * @return array{0:int|string,1:string,2:int}|null
	 */
	private function next( int $i ): ?array {
		return $this->t[ $i + 1 ] ?? null;
	}

	/**
	 * Index of the parenthesis matching the one at $open.
	 *
	 * @param int $open Index of '('.
	 */
	private function match_paren( int $open ): int {
		$depth = 0;
		$count = count( $this->t );
		for ( $j = $open; $j < $count; $j++ ) {
			$c = $this->t[ $j ][0];
			if ( '(' === $c ) {
				++$depth;
			} elseif ( ')' === $c ) {
				--$depth;
				if ( 0 === $depth ) {
					return $j;
				}
			}
		}
		return $count - 1;
	}

	/**
	 * End of the statement starting at $i (index of ';' or of an unbalanced ')').
	 *
	 * @param int $i Index.
	 */
	private function statement_end( int $i ): int {
		$depth = 0;
		$count = count( $this->t );
		for ( $j = $i; $j < $count; $j++ ) {
			$c = $this->t[ $j ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				if ( 0 === $depth ) {
					return $j;
				}
				--$depth;
			} elseif ( ';' === $c && 0 === $depth ) {
				return $j;
			}
		}
		return $count - 1;
	}

	/**
	 * Lowercased function name of a name token.
	 *
	 * @param array $tok Token.
	 */
	private static function fname( array $tok ): string {
		return strtolower( ltrim( (string) $tok[1], '\\' ) );
	}

	/**
	 * Is the token at $i a call of a global function (not a method, not a definition)?
	 *
	 * @param int $i Index.
	 */
	private function is_function_call( int $i ): bool {
		$next = $this->next( $i );
		if ( ! $next || '(' !== $next[0] ) {
			return false;
		}
		$prev = $this->prev( $i );
		if ( $prev && is_int( $prev[0] ) && in_array( $prev[0], array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW, T_CONST ), true ) ) {
			return false;
		}
		if ( $prev && '&' === $prev[0] ) {
			$before = $this->prev( $i - 1 );
			if ( $before && T_FUNCTION === $before[0] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Describe a token range.
	 *
	 * @param int $from Start index (inclusive).
	 * @param int $to   End index (inclusive).
	 * @return array{input:bool,decode:bool,strong_decode:bool,variable:bool,literal_only:bool,hex:bool,strings:string[],calls:string[]}
	 */
	private function describe( int $from, int $to ): array {
		$out = array(
			'input'         => false,
			'decode'        => false,
			'strong_decode' => false,
			'variable'      => false,
			'literal_only'  => true,
			'hex'           => false,
			'strings'       => array(),
			'calls'         => array(),
		);
		for ( $j = $from; $j <= $to; $j++ ) {
			$tok = $this->t[ $j ] ?? null;
			if ( ! $tok ) {
				break;
			}
			if ( T_VARIABLE === $tok[0] ) {
				$out['literal_only'] = false;
				if ( $this->is_input_variable( $j ) ) {
					$out['input'] = true;
				} elseif ( '$this' !== $tok[1] ) {
					$out['variable'] = true;
				}
			} elseif ( ( T_STRING === $tok[0] || T_NAME_FULLY_QUALIFIED === $tok[0] ) && $this->is_function_call( $j ) ) {
				$name                = self::fname( $tok );
				$out['calls'][]      = $name;
				$out['literal_only'] = false;
				if ( in_array( $name, self::DECODERS, true ) ) {
					$out['decode'] = true;
				}
				if ( in_array( $name, self::STRONG_DECODERS, true ) ) {
					$out['strong_decode'] = true;
				}
				if ( 'file_get_contents' === $name || 'fopen' === $name ) {
					$args = $this->string_args( $j );
					foreach ( $args as $arg ) {
						if ( str_contains( strtolower( $arg ), 'php://input' ) ) {
							$out['input'] = true;
						}
					}
				}
				if ( in_array( $name, array( 'getallheaders', 'apache_request_headers' ), true ) ) {
					$out['input'] = true;
				}
			} elseif ( T_CONSTANT_ENCAPSED_STRING === $tok[0] || T_ENCAPSED_AND_WHITESPACE === $tok[0] ) {
				$out['strings'][] = $tok[1];
				if ( preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $tok[1] ) >= 4 ) {
					$out['hex'] = true;
				}
			} elseif ( in_array( $tok[0], array( T_STRING, T_NAME_FULLY_QUALIFIED, T_NAME_QUALIFIED, T_DOUBLE_COLON, T_OBJECT_OPERATOR ), true ) ) {
				$out['literal_only'] = false;
			}
		}
		return $out;
	}

	/**
	 * Is the variable at $j request input? $_SERVER only counts for HTTP_* headers and similar.
	 *
	 * @param int $j Index.
	 */
	private function is_input_variable( int $j ): bool {
		$name = $this->t[ $j ][1];
		if ( ! in_array( $name, self::INPUT_VARS, true ) ) {
			return false;
		}
		if ( '$_SERVER' !== $name ) {
			return true;
		}
		$open = $this->next( $j );
		$key  = $this->t[ $j + 2 ] ?? null;
		if ( $open && '[' === $open[0] && $key && T_CONSTANT_ENCAPSED_STRING === $key[0] ) {
			$k = strtoupper( trim( $key[1], '\'"' ) );
			return str_starts_with( $k, 'HTTP_' ) || in_array( $k, array( 'QUERY_STRING', 'REQUEST_URI', 'PATH_INFO', 'PHP_AUTH_USER', 'PHP_AUTH_PW' ), true );
		}
		return false;
	}

	/**
	 * String literal arguments of the call at $i.
	 *
	 * @param int $i Name index.
	 * @return string[]
	 */
	private function string_args( int $i ): array {
		$open  = $i + 1;
		$close = $this->match_paren( $open );
		$out   = array();
		for ( $j = $open; $j <= $close; $j++ ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $this->t[ $j ][0] ) {
				$out[] = $this->t[ $j ][1];
			}
		}
		return $out;
	}

	/**
	 * Split the arguments of a call into top-level segments [from, to].
	 *
	 * @param int $open Index of '('.
	 * @return array<int,array{0:int,1:int}>
	 */
	private function arg_segments( int $open ): array {
		$close = $this->match_paren( $open );
		$segs  = array();
		$start = $open + 1;
		$depth = 0;
		for ( $j = $open + 1; $j < $close; $j++ ) {
			$c = $this->t[ $j ][0];
			if ( '(' === $c || '[' === $c || '{' === $c ) {
				++$depth;
			} elseif ( ')' === $c || ']' === $c || '}' === $c ) {
				--$depth;
			} elseif ( ',' === $c && 0 === $depth ) {
				$segs[] = array( $start, $j - 1 );
				$start  = $j + 1;
			}
		}
		if ( $start <= $close - 1 ) {
			$segs[] = array( $start, $close - 1 );
		}
		return $segs;
	}

	/**
	 * Eval.
	 *
	 * @param int $i Index of T_EVAL.
	 */
	private function on_eval( int $i ): void {
		$line = $this->t[ $i ][2];
		$next = $this->next( $i );
		if ( ! $next || '(' !== $next[0] ) {
			return;
		}
		$close                       = $this->match_paren( $i + 1 );
		$d                           = $this->describe( $i + 2, $close - 1 );
		$this->facts['eval_lines'][] = $line;
		if ( $d['input'] ) {
			$this->signal( 'php.eval_input', Severity::CRITICAL, $line );
		} elseif ( $d['decode'] || $d['hex'] ) {
			$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
		} elseif ( $d['variable'] || $d['calls'] ) {
			$this->signal( 'php.eval_dynamic', Severity::HIGH, $line );
		} else {
			$this->signal( 'php.eval_literal', Severity::MEDIUM, $line );
		}
	}

	/**
	 * Include and require statements.
	 *
	 * @param int $i Index.
	 */
	private function on_include( int $i ): void {
		$line = $this->t[ $i ][2];
		$end  = $this->statement_end( $i + 1 );
		$d    = $this->describe( $i + 1, $end - 1 );
		if ( $d['input'] ) {
			$this->signal( 'php.include_input', Severity::CRITICAL, $line );
			return;
		}
		if ( $d['strong_decode'] || $d['hex'] ) {
			$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
			return;
		}
		foreach ( $d['strings'] as $str ) {
			$s = strtolower( trim( $str, '\'"' ) );
			if ( preg_match( '/\.(ico|png|jpe?g|gif|bmp|webp|txt|log|dat|tmp|bak|zip|pdf)$/', $s ) ) {
				$this->signal( 'php.include_nonphp', Severity::HIGH, $line );
				return;
			}
		}
	}

	/**
	 * Function names.
	 *
	 * @param int $i Index.
	 */
	private function on_name( int $i ): void {
		if ( ! $this->is_function_call( $i ) ) {
			return;
		}
		$name  = self::fname( $this->t[ $i ] );
		$line  = $this->t[ $i ][2];
		$open  = $i + 1;
		$close = $this->match_paren( $open );

		if ( in_array( $name, array( 'add_filter', 'add_action' ), true ) ) {
			$first = $this->next( $i + 1 );
			if ( $first && T_CONSTANT_ENCAPSED_STRING === $first[0] && in_array( strtolower( trim( (string) $first[1], '\'"' ) ), self::PLUGIN_LIST_HOOKS, true ) ) {
				$this->signal( 'php.hides_plugins', Severity::HIGH, $line );
			}
		}

		if ( in_array( $name, self::DECODERS, true ) ) {
			++$this->facts['decode_calls'];
			if ( in_array( $name, self::STRONG_DECODERS, true ) ) {
				$inner = $this->describe( $open + 1, $close - 1 );
				// Count chains once: only at the outermost decoder.
				if ( $inner['decode'] && ! $this->inside_decoder( $i ) ) {
					$inner_strong = count( array_intersect( $inner['calls'], self::STRONG_DECODERS ) ) > 0;
					if ( $inner_strong ) {
						$this->signal( 'php.decode_chain', Severity::HIGH, $line );
					}
				}
			}
			return;
		}

		if ( in_array( $name, self::EXEC, true ) ) {
			$d = $this->describe( $open + 1, $close - 1 );
			if ( $d['input'] ) {
				$this->signal( 'php.exec_input', Severity::CRITICAL, $line );
			} elseif ( $d['strong_decode'] || $d['hex'] ) {
				$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
			} elseif ( $d['variable'] || $d['calls'] ) {
				$this->signal( 'php.exec_dynamic', Severity::LOW, $line );
			} else {
				$this->signal( 'php.exec_literal', Severity::INFO, $line );
			}
			return;
		}

		if ( 'assert' === $name ) {
			$d = $this->describe( $open + 1, $close - 1 );
			if ( $d['input'] ) {
				$this->signal( 'php.eval_input', Severity::CRITICAL, $line );
			} elseif ( $d['strong_decode'] || $d['hex'] ) {
				$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
			}
			return;
		}

		if ( 'create_function' === $name ) {
			$d = $this->describe( $open + 1, $close - 1 );
			if ( $d['input'] ) {
				$this->signal( 'php.eval_input', Severity::CRITICAL, $line );
			} elseif ( $d['strong_decode'] || $d['hex'] ) {
				$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
			} else {
				$this->signal( 'php.create_function', Severity::MEDIUM, $line );
			}
			return;
		}

		if ( 'preg_replace' === $name ) {
			$segs = $this->arg_segments( $open );
			if ( $segs ) {
				$first = $this->describe( $segs[0][0], $segs[0][1] );
				$all   = $this->describe( $open + 1, $close - 1 );
				if ( $first['strings'] ) {
					// Join concatenated pieces into one pattern before looking at the modifiers.
					$pattern = '';
					foreach ( $first['strings'] as $piece ) {
						$pattern .= substr( $piece, 1, -1 );
					}
					if ( self::has_e_modifier( "'" . $pattern . "'" ) ) {
						$this->signal( 'php.preg_e', $all['input'] ? Severity::CRITICAL : Severity::HIGH, $line );
						return;
					}
				}
				if ( $first['strong_decode'] ) {
					$this->signal( 'php.preg_e', Severity::HIGH, $line, 'obfuscated pattern' );
				}
			}
			return;
		}

		if ( isset( self::CALLBACK_ARG[ $name ] ) ) {
			$segs = $this->arg_segments( $open );
			$pos  = self::CALLBACK_ARG[ $name ];
			if ( isset( $segs[ $pos ] ) ) {
				$d = $this->describe( $segs[ $pos ][0], $segs[ $pos ][1] );
				if ( $d['input'] ) {
					$this->signal( 'php.callable_input', Severity::CRITICAL, $line );
				} elseif ( $d['strong_decode'] || $d['hex'] ) {
					$this->signal( 'php.eval_decoded', Severity::CRITICAL, $line );
				} else {
					foreach ( $d['strings'] as $str ) {
						$callable = strtolower( trim( $str, '\'"' ) );
						if ( in_array( $callable, array( 'assert', 'eval', 'system', 'exec', 'shell_exec', 'passthru', 'create_function' ), true ) ) {
							$all = $this->describe( $open + 1, $close - 1 );
							$this->signal( $all['input'] ? 'php.callable_input' : 'php.exec_dynamic', $all['input'] ? Severity::CRITICAL : Severity::MEDIUM, $line );
						}
					}
				}
			}
			return;
		}

		if ( in_array( $name, self::WRITERS, true ) ) {
			$d    = $this->describe( $open + 1, $close - 1 );
			$segs = $this->arg_segments( $open );
			if ( $d['input'] && ! in_array( '$_FILES', $this->variables_in( $open + 1, $close - 1 ), true ) ) {
				$this->signal( 'php.write_input', Severity::HIGH, $line );
			}
			if ( isset( $segs[0] ) ) {
				$target = $this->describe( $segs[0][0], $segs[0][1] );
				foreach ( $target['strings'] as $str ) {
					if ( preg_match( '/\.ph(p\d?|tml|ar)[\'"]?$/i', $str ) ) {
						$this->facts['php_writes'][] = $line;
					}
				}
			}
			return;
		}

		if ( in_array( $name, self::REMOTE, true ) ) {
			$strings = $this->string_args( $i );
			foreach ( $strings as $str ) {
				if ( preg_match( '#^[\'"]https?://#i', $str ) ) {
					$this->facts['remote_lines'][] = $line;
					return;
				}
			}
			if ( 'curl_exec' === $name ) {
				$this->facts['remote_lines'][] = $line;
			}
		}
	}

	/**
	 * Is the call at $i an argument of another decoder call?
	 *
	 * @param int $i Index.
	 */
	private function inside_decoder( int $i ): bool {
		$depth = 0;
		for ( $j = $i - 1; $j >= 0 && $j > $i - 200; $j-- ) {
			$c = $this->t[ $j ][0];
			if ( ')' === $c ) {
				++$depth;
			} elseif ( '(' === $c ) {
				if ( 0 === $depth ) {
					$name = $this->t[ $j - 1 ] ?? null;
					if ( $name && ( T_STRING === $name[0] || T_NAME_FULLY_QUALIFIED === $name[0] ) && in_array( self::fname( $name ), self::DECODERS, true ) ) {
						return true;
					}
					return false;
				}
				--$depth;
			} elseif ( ';' === $c ) {
				return false;
			}
		}
		return false;
	}

	/**
	 * Variable names in a range.
	 *
	 * @param int $from From.
	 * @param int $to   To.
	 * @return string[]
	 */
	private function variables_in( int $from, int $to ): array {
		$out = array();
		for ( $j = $from; $j <= $to; $j++ ) {
			if ( isset( $this->t[ $j ] ) && T_VARIABLE === $this->t[ $j ][0] ) {
				$out[] = $this->t[ $j ][1];
			}
		}
		return $out;
	}

	/**
	 * Does a regex literal use the /e modifier?
	 *
	 * @param string $literal Quoted string literal.
	 */
	public static function has_e_modifier( string $literal ): bool {
		$s = substr( $literal, 1, -1 );
		if ( strlen( $s ) < 3 ) {
			return false;
		}
		$delim = $s[0];
		if ( ctype_alnum( $delim ) || '\\' === $delim || ctype_space( $delim ) ) {
			return false;
		}
		$closing = array(
			'(' => ')',
			'{' => '}',
			'[' => ']',
			'<' => '>',
		);
		$end     = $closing[ $delim ] ?? $delim;
		$pos     = strrpos( $s, $end );
		if ( false === $pos || 0 === $pos ) {
			return false;
		}
		$mods = substr( $s, $pos + 1 );
		return (bool) preg_match( '/^[a-zA-Z]*e[a-zA-Z]*$/', $mods );
	}

	/**
	 * Variables: dynamic calls through request input or $GLOBALS.
	 *
	 * @param int $i Index.
	 */
	private function on_variable( int $i ): void {
		$name = $this->t[ $i ][1];
		$line = $this->t[ $i ][2];
		$prev = $this->prev( $i );
		if ( $prev && is_int( $prev[0] ) && in_array( $prev[0], array( T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON, T_NEW ), true ) ) {
			return;
		}
		// Skip array access such as $x['a']['b'] followed by a call.
		$j     = $i + 1;
		$count = count( $this->t );
		while ( $j < $count && ( '[' === $this->t[ $j ][0] || '{' === $this->t[ $j ][0] ) ) {
			$depth = 0;
			for ( ; $j < $count; $j++ ) {
				$c = $this->t[ $j ][0];
				if ( '[' === $c || '{' === $c ) {
					++$depth;
				} elseif ( ']' === $c || '}' === $c ) {
					--$depth;
					if ( 0 === $depth ) {
						++$j;
						break;
					}
				}
			}
		}
		if ( $j >= $count || '(' !== $this->t[ $j ][0] ) {
			return;
		}
		// It is a call through a variable.
		if ( $this->is_input_variable( $i ) || in_array( $name, array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ), true ) ) {
			$this->signal( 'php.callable_input', Severity::CRITICAL, $line );
			return;
		}
		if ( '$GLOBALS' === $name && $j > $i + 1 ) {
			$this->signal( 'php.globals_call', Severity::HIGH, $line );
			return;
		}
		$close = $this->match_paren( $j );
		$d     = $this->describe( $j + 1, $close - 1 );
		if ( $d['input'] ) {
			$this->signal( 'php.callable_input', Severity::HIGH, $line, 'variable function receives request input' );
		}
	}

	/**
	 * Variable variables: ${"..."} with escape codes.
	 *
	 * @param int $i Index of '$'.
	 */
	private function on_dollar( int $i ): void {
		$next = $this->next( $i );
		if ( ! $next || '{' !== $next[0] ) {
			return;
		}
		$str = $this->t[ $i + 2 ] ?? null;
		if ( $str && ( T_CONSTANT_ENCAPSED_STRING === $str[0] ) && preg_match( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $str[1] ) ) {
			$this->signal( 'php.globals_call', Severity::HIGH, $str[2] );
		}
	}

	/**
	 * Backtick shell execution.
	 *
	 * @param int $i Index of opening backtick.
	 * @return int Index of closing backtick.
	 */
	private function on_backtick( int $i ): int {
		$line  = $this->t[ $i ][2];
		$count = count( $this->t );
		$end   = $i + 1;
		while ( $end < $count && '`' !== $this->t[ $end ][0] ) {
			++$end;
		}
		$d = $this->describe( $i + 1, $end - 1 );
		if ( $d['input'] ) {
			$this->signal( 'php.exec_input', Severity::CRITICAL, $line );
		} elseif ( $d['variable'] ) {
			$this->signal( 'php.exec_dynamic', Severity::LOW, $line );
		} else {
			$this->signal( 'php.exec_literal', Severity::INFO, $line );
		}
		return $end;
	}

	/**
	 * Strings: hidden names, long encoded blobs.
	 *
	 * @param int $i Index.
	 */
	private function on_string( int $i ): void {
		$raw  = $this->t[ $i ][1];
		$line = $this->t[ $i ][2];
		$len  = strlen( $raw );

		// Escape-coded text.
		$escapes = preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $raw );
		if ( $escapes >= 4 ) {
			$decoded = self::decode_escapes( $raw );
			$lower   = strtolower( $decoded );
			foreach ( self::DANGEROUS_NAMES as $danger ) {
				if ( str_contains( $lower, $danger ) ) {
					$this->signal( 'php.hex_strings', Severity::HIGH, $line, 'decodes to: ' . $danger );
					return;
				}
			}
			if ( $escapes >= 16 && ( $escapes * 4 ) > ( $len * 0.6 ) && self::is_mostly_printable( $decoded ) ) {
				$this->signal( 'php.hex_strings', Severity::LOW, $line );
			}
		}

		// Long base64 or hex blob.
		if ( $len > 1000 ) {
			$body = trim( $raw, '\'"' );
			if ( str_starts_with( $body, 'data:' ) || str_contains( substr( $body, 0, 60 ), ';base64,' ) ) {
				return;
			}
			$compact = preg_replace( '/\s+/', '', $body );
			if ( strlen( $compact ) > 1000 && ( preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $compact ) || preg_match( '/^[0-9a-fA-F]+$/', $compact ) ) ) {
				$this->facts['blob_lines'][] = $line;
			}
		}
	}

	/**
	 * Decode \x.. and \ooo escapes.
	 *
	 * @param string $raw Raw literal.
	 */
	public static function decode_escapes( string $raw ): string {
		$s = preg_replace_callback( '/\\\\x([0-9a-fA-F]{2})/', static fn( $m ) => chr( hexdec( $m[1] ) ), $raw );
		return (string) preg_replace_callback( '/\\\\([0-7]{3})/', static fn( $m ) => chr( octdec( $m[1] ) % 256 ), (string) $s );
	}

	/**
	 * Is a string mostly printable ASCII?
	 *
	 * @param string $s String.
	 */
	private static function is_mostly_printable( string $s ): bool {
		if ( '' === $s ) {
			return false;
		}
		$printable = preg_match_all( '/[\x20-\x7e]/', $s );
		return $printable / strlen( $s ) > 0.85;
	}

	/**
	 * File-level combinations.
	 */
	private function combinations(): void {
		if ( ! empty( $this->facts['blob_lines'] ) ) {
			$severity = $this->facts['decode_calls'] > 0 || $this->facts['eval_lines'] ? Severity::HIGH : Severity::MEDIUM;
			foreach ( array_slice( $this->facts['blob_lines'], 0, 3 ) as $line ) {
				$this->signal( 'php.long_encoded_string', $severity, $line );
			}
		}
		if ( $this->facts['remote_lines'] && ( $this->facts['eval_lines'] || $this->facts['php_writes'] ) ) {
			$line = $this->facts['eval_lines'][0] ?? $this->facts['php_writes'][0];
			$this->signal( 'php.remote_exec', Severity::HIGH, $line );
		}
	}

	/**
	 * Very long lines combined with decoding or eval.
	 *
	 * @param string $path Relative path.
	 */
	private function long_lines( string $path ): void {
		if ( str_ends_with( $path, '.l10n.php' ) || str_contains( $path, '.min.' ) ) {
			return;
		}
		foreach ( $this->lines as $index => $text ) {
			if ( strlen( $text ) < 5000 ) {
				continue;
			}
			if ( preg_match( '/\b(eval|base64_decode|gzinflate|gzuncompress|str_rot13|assert)\s*\(|\\\\x[0-9a-f]{2}/i', $text ) ) {
				$this->signal( 'php.long_line', Severity::MEDIUM, $index + 1 );
				return;
			}
		}
	}
}
