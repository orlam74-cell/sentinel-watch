<?php
/**
 * Line based diff (Myers algorithm) for the file history page.
 *
 * Output is plain data; the view escapes every line.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Diff.
 */
final class Diff {

	/**
	 * Max edit distance before falling back to "replace everything".
	 */
	private const MAX_D = 3000;

	/**
	 * Compute the diff between two texts.
	 *
	 * Each op: array{type:string,old:int|null,new:int|null,text:string} with type ' ' (same), '-' (removed), '+' (added).
	 * Adjacent removed+added blocks are labelled 'changed' in the hunk summary.
	 *
	 * @param string $old_text Old text.
	 * @param string $new_text New text.
	 * @return array<int,array{type:string,old:int|null,new:int|null,text:string}>
	 */
	public static function lines( string $old_text, string $new_text ): array {
		$a = self::split( $old_text );
		$b = self::split( $new_text );

		// Trim common prefix and suffix to keep the core small.
		$start = 0;
		$n     = count( $a );
		$m     = count( $b );
		while ( $start < $n && $start < $m && $a[ $start ] === $b[ $start ] ) {
			++$start;
		}
		$end_a = $n;
		$end_b = $m;
		while ( $end_a > $start && $end_b > $start && $a[ $end_a - 1 ] === $b[ $end_b - 1 ] ) {
			--$end_a;
			--$end_b;
		}

		$ops = array();
		for ( $i = 0; $i < $start; $i++ ) {
			$ops[] = array(
				'type' => ' ',
				'old'  => $i + 1,
				'new'  => $i + 1,
				'text' => $a[ $i ],
			);
		}

		$core_a = array_slice( $a, $start, $end_a - $start );
		$core_b = array_slice( $b, $start, $end_b - $start );
		$middle = self::myers( $core_a, $core_b );
		if ( null === $middle ) {
			$middle = array();
			foreach ( $core_a as $i => $line ) {
				$middle[] = array( '-', $i, null );
			}
			foreach ( $core_b as $j => $line ) {
				$middle[] = array( '+', null, $j );
			}
		}
		foreach ( $middle as $op ) {
			list( $type, $i, $j ) = $op;
			$ops[]                = array(
				'type' => $type,
				'old'  => null === $i ? null : $start + $i + 1,
				'new'  => null === $j ? null : $start + $j + 1,
				'text' => null === $i ? $core_b[ $j ] : $core_a[ $i ],
			);
		}

		for ( $k = 0; $k < $n - $end_a; $k++ ) {
			$ops[] = array(
				'type' => ' ',
				'old'  => $end_a + $k + 1,
				'new'  => $end_b + $k + 1,
				'text' => $a[ $end_a + $k ],
			);
		}
		return $ops;
	}

	/**
	 * Summary counts: added, removed and changed lines.
	 *
	 * @param array<int,array<string,mixed>> $ops Ops.
	 * @return array{added:int,removed:int,changed:int}
	 */
	public static function summary( array $ops ): array {
		$added   = 0;
		$removed = 0;
		$changed = 0;
		$count   = count( $ops );
		$i       = 0;
		while ( $i < $count ) {
			if ( ' ' === $ops[ $i ]['type'] ) {
				++$i;
				continue;
			}
			$minus = 0;
			$plus  = 0;
			while ( $i < $count && ' ' !== $ops[ $i ]['type'] ) {
				if ( '-' === $ops[ $i ]['type'] ) {
					++$minus;
				} else {
					++$plus;
				}
				++$i;
			}
			$pair     = min( $minus, $plus );
			$changed += $pair;
			$removed += $minus - $pair;
			$added   += $plus - $pair;
		}
		return array(
			'added'   => $added,
			'removed' => $removed,
			'changed' => $changed,
		);
	}

	/**
	 * Group ops into hunks with context lines.
	 *
	 * @param array<int,array<string,mixed>> $ops     Ops.
	 * @param int                            $context Context lines.
	 * @return array<int,array<int,array<string,mixed>>>
	 */
	public static function hunks( array $ops, int $context = 3 ): array {
		$count = count( $ops );
		$keep  = array_fill( 0, $count, false );
		foreach ( $ops as $i => $op ) {
			if ( ' ' !== $op['type'] ) {
				$last = min( $count - 1, $i + $context );
				for ( $k = max( 0, $i - $context ); $k <= $last; $k++ ) {
					$keep[ $k ] = true;
				}
			}
		}
		$hunks   = array();
		$current = array();
		foreach ( $ops as $i => $op ) {
			if ( $keep[ $i ] ) {
				$current[] = $op;
			} elseif ( $current ) {
				$hunks[] = $current;
				$current = array();
			}
		}
		if ( $current ) {
			$hunks[] = $current;
		}
		return $hunks;
	}

	/**
	 * Split text into lines without line endings.
	 *
	 * @param string $text Text.
	 * @return string[]
	 */
	private static function split( string $text ): array {
		if ( '' === $text ) {
			return array();
		}
		$lines = preg_split( '/\r\n|\r|\n/', $text );
		if ( '' === end( $lines ) ) {
			array_pop( $lines );
		}
		return $lines;
	}

	/**
	 * Myers O(ND) shortest edit script.
	 *
	 * @param string[] $a Old lines.
	 * @param string[] $b New lines.
	 * @return array<int,array{0:string,1:int|null,2:int|null}>|null Null when the distance is too large.
	 */
	private static function myers( array $a, array $b ): ?array {
		$n   = count( $a );
		$m   = count( $b );
		$max = $n + $m;
		if ( 0 === $max ) {
			return array();
		}
		$v     = array( 1 => 0 );
		$trace = array();
		$found = false;
		$limit = min( $max, self::MAX_D );
		for ( $d = 0; $d <= $limit; $d++ ) {
			$trace[] = $v;
			for ( $k = -$d; $k <= $d; $k += 2 ) {
				if ( -$d === $k || ( $d !== $k && ( $v[ $k - 1 ] ?? -1 ) < ( $v[ $k + 1 ] ?? -1 ) ) ) {
					$x = $v[ $k + 1 ] ?? 0;
				} else {
					$x = ( $v[ $k - 1 ] ?? 0 ) + 1;
				}
				$y = $x - $k;
				while ( $x < $n && $y < $m && $a[ $x ] === $b[ $y ] ) {
					++$x;
					++$y;
				}
				$v[ $k ] = $x;
				if ( $x >= $n && $y >= $m ) {
					$found = true;
					break 2;
				}
			}
		}
		if ( ! $found ) {
			return null;
		}
		$trace[] = $v;

		// Backtrack.
		$ops = array();
		$x   = $n;
		$y   = $m;
		for ( $d = count( $trace ) - 2; $d >= 0; $d-- ) {
			$vd = $trace[ $d ];
			$k  = $x - $y;
			if ( -$d === $k || ( $d !== $k && ( $vd[ $k - 1 ] ?? -1 ) < ( $vd[ $k + 1 ] ?? -1 ) ) ) {
				$prev_k = $k + 1;
			} else {
				$prev_k = $k - 1;
			}
			$prev_x = $vd[ $prev_k ] ?? 0;
			$prev_y = $prev_x - $prev_k;
			while ( $x > $prev_x && $y > $prev_y ) {
				--$x;
				--$y;
				$ops[] = array( ' ', $x, $y );
			}
			if ( $d > 0 ) {
				if ( $x === $prev_x ) {
					--$y;
					$ops[] = array( '+', null, $y );
				} else {
					--$x;
					$ops[] = array( '-', $x, null );
				}
			}
			$x = $prev_x;
			$y = $prev_y;
		}
		// Remaining diagonal at d = 0.
		while ( $x > 0 && $y > 0 ) {
			--$x;
			--$y;
			$ops[] = array( ' ', $x, $y );
		}
		return array_reverse( $ops );
	}
}
