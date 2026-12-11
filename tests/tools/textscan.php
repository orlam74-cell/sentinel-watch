<?php
define('ABSPATH','/tmp/'); function __($s){return $s;}
require __DIR__.'/../../sentinel-watch/includes/core/class-severity.php';
require __DIR__.'/../../sentinel-watch/includes/detection/class-text-analyzer.php';
use NalO\SentinelWatch\Detection\Text_Analyzer;
$a=new Text_Analyzer(); $n=0;$h=0;
foreach(new RecursiveIteratorIterator(new RecursiveDirectoryIterator($argv[1],FilesystemIterator::SKIP_DOTS)) as $f){
 $ext=strtolower($f->getExtension()); $php=in_array($ext,['php','phtml','inc']); $n++;
 if($f->getSize()>5*1024*1024) continue;
 foreach($a->analyze(file_get_contents($f->getPathname()),$ext,$php,$argv[2]??'other') as $s){$h++; printf("%-8s %-18s %s:%d %s\n",$s['severity'],$s['rule'],$f->getPathname(),$s['line'],substr($s['evidence'],0,120));}
}
fprintf(STDERR,"files=%d hits=%d\n",$n,$h);
