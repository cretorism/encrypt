<?php
// Application-independent runtime health probe executed through Nginx -> PHP-FPM
// on internal loopback port 127.0.0.1:8081/healthz (never depends on Laravel routes).
http_response_code(200);
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
echo "ok\n";
