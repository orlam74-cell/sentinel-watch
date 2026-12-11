<?php
// Usage: php analyze.php <dir-or-file> [min-severity]
define('ABSPATH', '/tmp/');
function __($s){return $s;}
require __DIR__.'/../../sentinel-watch/includes/core/class-severity.php';
require __DIR__.'/../../sentinel-watch/includes/detection/class-php-analyzer.php';
use NalO\SentinelWatch\Detection\Php_Analyzer; use NalO\SentinelWatch\Core\Severity;
$target=$argv[1]; $min=Severity::rank($argv[2]??'low');
$files = is_dir($target) ? new RecursiveIteratorIterator(new RecursiveDirectoryIterator($target, FilesystemIterator::SKIP_DOTS)) : [new SplFileInfo($target)];
$a=new Php_Analyzer(); $n=0; $hits=0; $t=microtime(true);
foreach($files as $f){ if(!preg_match('/\.php$/',$f->getFilename())) continue; $n++;
 foreach($a->analyze(file_get_contents($f->getPathname()), $f->getPathname()) as $s){ if(Severity::rank($s['severity'])<$min) continue; $hits++;
  printf("%-8s %-24s %s:%d  %s\n",$s['severity'],$s['rule'],$f->getPathname(),$s['line'],substr($s['evidence'],0,140)); } }
fprintf(STDERR,"files=%d hits=%d time=%.2fs\n",$n,$hits,microtime(true)-$t);
