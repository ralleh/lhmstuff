$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
# Windows PowerShell 5.1 can default to TLS 1.0, which most S3 endpoints reject
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-HmacSha256([byte[]]$Key, [string]$Text) {
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($Key)
    return $hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
}

try {
    $config = Get-Content -Raw (Join-Path $PSScriptRoot "s3_config.json") | ConvertFrom-Json

    # DPAPI: only the Windows user who encrypted the secret can decrypt it, and only on the same machine
    $secureSecret = Get-Content (Join-Path $PSScriptRoot $config.secretFile) | ConvertTo-SecureString
    $secretAccessKey = [Net.NetworkCredential]::new("", $secureSecret).Password

    if ($config.bucket) {
        $canonicalUri = "/" + $config.bucket + "/"
        $canonicalQuery = "list-type=2&max-keys=1"
        $uri = [Uri]($config.endpoint.TrimEnd("/") + $canonicalUri + "?" + $canonicalQuery)
    } else {
        $canonicalUri = "/"
        $canonicalQuery = ""
        $uri = [Uri]($config.endpoint.TrimEnd("/") + $canonicalUri)
    }

    $amzDate = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'")
    $dateStamp = $amzDate.Substring(0, 8)
    $scope = $dateStamp + "/" + $config.region + "/s3/aws4_request"

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    [byte[]]$payloadHashBytes = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes(""))
    $payloadHash = [BitConverter]::ToString($payloadHashBytes).Replace("-", "").ToLower()

    $canonicalRequest = "GET`n" +
        $canonicalUri + "`n" +
        $canonicalQuery + "`n" +
        "host:" + $uri.Authority + "`n" +
        "x-amz-content-sha256:" + $payloadHash + "`n" +
        "x-amz-date:" + $amzDate + "`n" +
        "`n" +
        "host;x-amz-content-sha256;x-amz-date`n" +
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

    $authorization = "AWS4-HMAC-SHA256 Credential=" + $config.accessKeyId + "/" + $scope + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + $signature

    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $uri)
    [void]$request.Headers.TryAddWithoutValidation("x-amz-date", $amzDate)
    [void]$request.Headers.TryAddWithoutValidation("x-amz-content-sha256", $payloadHash)
    [void]$request.Headers.TryAddWithoutValidation("Authorization", $authorization)

    $client = [System.Net.Http.HttpClient]::new()
    $response = $client.SendAsync($request).GetAwaiter().GetResult()
    $responseBody = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()

    if (-not $response.IsSuccessStatusCode) {
        Write-Output ("ERROR " + [int]$response.StatusCode + " " + $responseBody)
        exit 1
    }

    if ($config.bucket) {
        Write-Output ("Connection OK, bucket " + $config.bucket + " reachable")
    } else {
        $bucketNames = ([xml]$responseBody).ListAllMyBucketsResult.Buckets.Bucket.Name
        Write-Output ("Connection OK, buckets: " + ($bucketNames -join ", "))
    }
} catch {
    Write-Output ("ERROR " + $_.Exception.GetBaseException().Message)
    exit 1
}
