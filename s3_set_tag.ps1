$listFileName = "file_list.txt"
$tagKey = "SWIM_State"
$tagValue = "protocolProcessingSuccessful"

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
# Windows PowerShell 5.1 can default to TLS 1.0, which most S3 endpoints reject
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-HmacSha256([byte[]]$Key, [string]$Text) {
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
    return $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
}

function Write-Log([string]$Message) {
    Write-Output ("[" + (Get-Date -Format "HH:mm:ss") + "] " + $Message)
}

$listFile = Join-Path $PSScriptRoot $listFileName
if (-not (Test-Path -LiteralPath $listFile)) {
    Write-Log ("[FILELIST] " + $listFile + " failed: file not found")
    exit 1
}

$config =Get-Content -Raw (Join-Path $PSScriptRoot "s3_config.json") | ConvertFrom-Json

# DPAPI: only the Windows user who encrypted the secret can decrypt it, and only on the same machine
$secureSecret = Get-Content (Join-Path $PSScriptRoot $config.secretFile) | ConvertTo-SecureString
$secretAccessKey = [Net.NetworkCredential]::new("", $secureSecret).Password

# PutObjectTagging replaces the whole tag set, so all other tags are removed
$body = "<Tagging><TagSet><Tag><Key>" + $tagKey + "</Key><Value>" + $tagValue + "</Value></Tag></TagSet></Tagging>"
[byte[]]$bodyBytes = [Text.Encoding]::UTF8.GetBytes($body)

$sha256 = [System.Security.Cryptography.SHA256]::Create()
[byte[]]$payloadHashBytes = $sha256.ComputeHash($bodyBytes)
$payloadHash = [BitConverter]::ToString($payloadHashBytes).Replace("-", "").ToLower()

$md5 = [System.Security.Cryptography.MD5]::Create()
[byte[]]$md5Bytes = $md5.ComputeHash($bodyBytes)
$contentMd5 = [Convert]::ToBase64String($md5Bytes)

$client = [System.Net.Http.HttpClient]::new()
# .NET Framework otherwise sends "Expect: 100-continue" on PUT, which some S3 gateways handle badly
$client.DefaultRequestHeaders.ExpectContinue = $false

$connectionTarget = $config.endpoint + " bucket " + $config.bucket
try {
    $canonicalUri = "/" + $config.bucket + "/"
    $canonicalQuery = "list-type=2&max-keys=1"
    $uri = [Uri]($config.endpoint.TrimEnd("/") + $canonicalUri + "?" + $canonicalQuery)

    $amzDate = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'")
    $dateStamp = $amzDate.Substring(0, 8)
    $scope = $dateStamp + "/" + $config.region + "/s3/aws4_request"

    [byte[]]$emptyHashBytes = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes(""))
    $emptyHash = [BitConverter]::ToString($emptyHashBytes).Replace("-", "").ToLower()

    $canonicalRequest = "GET`n" +
        $canonicalUri + "`n" +
        $canonicalQuery + "`n" +
        "host:" + $uri.Authority + "`n" +
        "x-amz-content-sha256:" + $emptyHash + "`n" +
        "x-amz-date:" + $amzDate + "`n" +
        "`n" +
        "host;x-amz-content-sha256;x-amz-date`n" +
        $emptyHash

    [byte[]]$canonicalHashBytes = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonicalRequest))
    $canonicalHash = [BitConverter]::ToString($canonicalHashBytes).Replace("-", "").ToLower()
    $stringToSign = "AWS4-HMAC-SHA256`n" + $amzDate + "`n" + $scope + "`n" + $canonicalHash

    [byte[]]$kDate = Get-HmacSha256 ([Text.Encoding]::UTF8.GetBytes("AWS4" + $secretAccessKey)) $dateStamp
    [byte[]]$kRegion = Get-HmacSha256 $kDate $config.region
    [byte[]]$kService = Get-HmacSha256 $kRegion "s3"
    [byte[]]$kSigning = Get-HmacSha256 $kService "aws4_request"
    [byte[]]$signatureBytes = Get-HmacSha256 $kSigning $stringToSign
    $signature = [BitConverter]::ToString($signatureBytes).Replace("-", "").ToLower()

    $authorization = "AWS4-HMAC-SHA256 Credential=" + $config.accessKeyId + "/" + $scope + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + $signature

    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $uri)
    [void]$request.Headers.TryAddWithoutValidation("x-amz-date", $amzDate)
    [void]$request.Headers.TryAddWithoutValidation("x-amz-content-sha256", $emptyHash)
    [void]$request.Headers.TryAddWithoutValidation("Authorization", $authorization)

    $response = $client.SendAsync($request).GetAwaiter().GetResult()

    if ($response.IsSuccessStatusCode) {
        Write-Log ("[CONNECTION] " + $connectionTarget + " successful")
    } else {
        $responseBody = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $errorCode = ""
        if ($responseBody -match "<Code>(.+?)</Code>") {
            $errorCode = $Matches[1]
        }
        Write-Log ("[CONNECTION] " + $connectionTarget + " failed: " + [int]$response.StatusCode + " " + $errorCode)
        exit 1
    }
} catch {
    Write-Log ("[CONNECTION] " + $connectionTarget + " failed: " + $_.Exception.GetBaseException().Message)
    exit 1
}

$keys = @(Get-Content -Encoding UTF8 -LiteralPath $listFile | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
$errorCount = 0

foreach ($key in $keys) {
    try {
        $encodedKey = ($key.Split("/") | ForEach-Object { [Uri]::EscapeDataString($_) }) -join "/"
        $canonicalUri = "/" + $config.bucket + "/" + $encodedKey
        $uri = [Uri]($config.endpoint.TrimEnd("/") + $canonicalUri + "?tagging=")

        $amzDate = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'")
        $dateStamp = $amzDate.Substring(0, 8)
        $scope = $dateStamp + "/" + $config.region + "/s3/aws4_request"

        $canonicalRequest = "PUT`n" +
            $canonicalUri + "`n" +
            "tagging=`n" +
            "content-md5:" + $contentMd5 + "`n" +
            "host:" + $uri.Authority + "`n" +
            "x-amz-content-sha256:" + $payloadHash + "`n" +
            "x-amz-date:" + $amzDate + "`n" +
            "`n" +
            "content-md5;host;x-amz-content-sha256;x-amz-date`n" +
            $payloadHash

        [byte[]]$canonicalHashBytes = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonicalRequest))
        $canonicalHash = [BitConverter]::ToString($canonicalHashBytes).Replace("-", "").ToLower()
        $stringToSign = "AWS4-HMAC-SHA256`n" + $amzDate + "`n" + $scope + "`n" + $canonicalHash

        [byte[]]$kDate = Get-HmacSha256 ([Text.Encoding]::UTF8.GetBytes("AWS4" + $secretAccessKey)) $dateStamp
        [byte[]]$kRegion = Get-HmacSha256 $kDate $config.region
        [byte[]]$kService = Get-HmacSha256 $kRegion "s3"
        [byte[]]$kSigning = Get-HmacSha256 $kService "aws4_request"
        [byte[]]$signatureBytes = Get-HmacSha256 $kSigning $stringToSign
        $signature = [BitConverter]::ToString($signatureBytes).Replace("-", "").ToLower()

        $authorization = "AWS4-HMAC-SHA256 Credential=" + $config.accessKeyId + "/" + $scope + ", SignedHeaders=content-md5;host;x-amz-content-sha256;x-amz-date, Signature=" + $signature

        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Put, $uri)
        $request.Content = [System.Net.Http.ByteArrayContent]::new($bodyBytes)
        $request.Content.Headers.ContentMD5 = $md5Bytes
        [void]$request.Headers.TryAddWithoutValidation("x-amz-date", $amzDate)
        [void]$request.Headers.TryAddWithoutValidation("x-amz-content-sha256", $payloadHash)
        [void]$request.Headers.TryAddWithoutValidation("Authorization", $authorization)

        $response = $client.SendAsync($request).GetAwaiter().GetResult()

        if ($response.IsSuccessStatusCode) {
            Write-Log ("[TAGGING] " + $key + " successful")
        } else {
            $errorCount++
            $responseBody = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $errorCode = ""
            if ($responseBody -match "<Code>(.+?)</Code>") {
                $errorCode = $Matches[1]
            }
            Write-Log ("[TAGGING] " + $key + " failed: " + [int]$response.StatusCode + " " + $errorCode)
        }
    } catch {
        $errorCount++
        Write-Log ("[TAGGING] " + $key + " failed: " + $_.Exception.GetBaseException().Message)
    }
}

$successCount = $keys.Count - $errorCount
Write-Output ("Tagged " + $successCount + "/" + $keys.Count + " files successfully")
if ($errorCount -gt 0) {
    exit 1
}
