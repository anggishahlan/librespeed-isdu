<?php

// Return the client IP and optional local or offline network information.

error_reporting(0);

define('OFFLINE_IPINFO_DB_FILE', 'country_asn.mmdb');

require_once 'getIP_util.php';

function getLocalOrPrivateIpInfo($ip){
    // ::1/128 is the only localhost ipv6 address. there are no others, no need to strpos this
    if ('::1' === $ip) {
        return 'localhost IPv6 access';
    }
    // simplified IPv6 link-local address (should match fe80::/10)
    if (stripos($ip, 'fe80:') === 0) {
        return 'link-local IPv6 access';
    }
    // fc00::/7 Unique Local IPv6 Unicast Addresses
    if (preg_match('/^(fc|fd)([0-9a-f]{0,4}:){1,7}[0-9a-f]{1,4}$/i', $ip) === 1) {
        return 'ULA IPv6 access';
    }
    // anything within the 127/8 range is localhost ipv4, the ip must start with 127.0
    if (strpos($ip, '127.') === 0) {
        return 'localhost IPv4 access';
    }
    // 10/8 private IPv4
    if (strpos($ip, '10.') === 0) {
        return 'private IPv4 access';
    }
    // 172.16/12 private IPv4
    if (preg_match('/^172\.(1[6-9]|2\d|3[01])\./', $ip) === 1) {
        return 'private IPv4 access';
    }
    // 192.168/16 private IPv4
    if (strpos($ip, '192.168.') === 0) {
        return 'private IPv4 access';
    }
    // IPv4 link-local
    if (strpos($ip, '169.254.') === 0) {
        return 'link-local IPv4 access';
    }
    return null;
}

if (PHP_VERSION_ID >= 80100){
    require_once("geoip2.phar");
}
function getIspInfo_ipinfoOfflineDb($ip){
    if (PHP_VERSION_ID < 80100 || !file_exists(OFFLINE_IPINFO_DB_FILE) || !is_readable(OFFLINE_IPINFO_DB_FILE)){
        return null;
    }
    $reader = new MaxMind\Db\Reader(OFFLINE_IPINFO_DB_FILE);
    $data = $reader->get($ip);
    if(!is_array($data)){
        return null;
    }
    $processedString = $ip.' - ' . $data['as_name'] . ', ' . $data['country_name'];
    return json_encode([
        'processedString' => $processedString,
        'rawIspInfo' => $data ?: '',
    ]);
}

function formatResponse_simple($ip,$ispName=null){
    $processedString=$ip;
    if(is_string($ispName)){
        $processedString.=' - '.$ispName;
    }
    return json_encode([
        'processedString' => $processedString,
        'rawIspInfo' => '',
    ]);
}

header('Content-Type: application/json; charset=utf-8');
if (isset($_GET['cors'])) {
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Methods: GET, POST');
}
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0, s-maxage=0');
header('Cache-Control: post-check=0, pre-check=0', false);
header('Pragma: no-cache');

$ip = getClientIp();
// Set HIDE_PROXY_IP to the reverse proxy's IP to avoid publishing that address.
// Other client addresses and separately collected telemetry are unchanged.
$proxyIp = getenv('HIDE_PROXY_IP');
$packIp = function($address){
    $packed = inet_pton($address);
    if(is_string($packed) && strlen($packed) === 16 &&
        substr($packed, 0, 12) === str_repeat("\0", 10)."\xff\xff"){
        return substr($packed, 12);
    }
    return $packed;
};
if(is_string($proxyIp) && filter_var($proxyIp, FILTER_VALIDATE_IP) !== false &&
    $packIp($ip) === $packIp($proxyIp)){
    echo formatResponse_simple('');
}elseif(isset($_GET['isp'])){
    // Use local addressing information or the bundled offline database.
    $localIpInfo = getLocalOrPrivateIpInfo($ip);
    //local ip, no need to fetch further information
    if (is_string($localIpInfo)) {
        echo formatResponse_simple($ip,$localIpInfo);
    }else{
        echo getIspInfo_ipinfoOfflineDb($ip) ?? formatResponse_simple($ip);
    }
}else{
    echo formatResponse_simple($ip);
}
