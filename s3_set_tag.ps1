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

function Send-S3Request([string]$Method, [string]$CanonicalUri, [string]$CanonicalQuery, [string]$Body) {
    $url = $config.endpoint.TrimEnd("/") + $CanonicalUri
    if ($CanonicalQuery -ne "") {
        $url = $url + "?" + $CanonicalQuery
    }
    $uri = [Uri]$url

    $amzDate = [DateTime]::UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'")
    $dateStamp = $amzDate.Substring(0, 8)
    $scope = $dateStamp + "/" + $config.region + "/s3/aws4_request"

    [byte[]]$bodyBytes = [Text.Encoding]::UTF8.GetBytes($Body)
    [byte[]]$payloadHashBytes = $sha256.ComputeHash($bodyBytes)
    $payloadHash = [BitConverter]::ToString($payloadHashBytes).Replace("-", "").ToLower()

    $canonicalHeaders = "host:" + $uri.Authority + "`n" +
        "x-amz-content-sha256:" + $payloadHash + "`n" +
        "x-amz-date:" + $amzDate + "`n"
    $signedHeaders = "host;x-amz-content-sha256;x-amz-date"

    if ($Body -ne "") {
        [byte[]]$md5Bytes = $md5.ComputeHash($bodyBytes)
        $contentMd5 = [Convert]::ToBase64String($md5Bytes)
        $canonicalHeaders = "content-md5:" + $contentMd5 + "`n" + $canonicalHeaders
        $signedHeaders = "content-md5;" + $signedHeaders
    }

    $canonicalRequest = $Method + "`n" +
        $CanonicalUri + "`n" +
        $CanonicalQuery + "`n" +
        $canonicalHeaders + "`n" +
        $signedHeaders + "`n" +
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

    $authorization = "AWS4-HMAC-SHA256 Credential=" + $config.accessKeyId + "/" + $scope + ", SignedHeaders=" + $signedHeaders + ", Signature=" + $signature

    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method), $uri)
    if ($Body -ne "") {
        $request.Content = [System.Net.Http.ByteArrayContent]::new($bodyBytes)
        $request.Content.Headers.ContentMD5 = $md5Bytes
    }
    [void]$request.Headers.TryAddWithoutValidation("x-amz-date", $amzDate)
    [void]$request.Headers.TryAddWithoutValidation("x-amz-content-sha256", $payloadHash)
    [void]$request.Headers.TryAddWithoutValidation("Authorization", $authorization)

    return $client.SendAsync($request).GetAwaiter().GetResult()
}

$listFile = Join-Path $PSScriptRoot $listFileName
if (-not (Test-Path -LiteralPath $listFile)) {
    Write-Log ("[FILELIST] " + $listFile + " failed: file not found")
    exit 1
}

$config = Get-Content -Raw (Join-Path $PSScriptRoot "s3_config.json") | ConvertFrom-Json

# DPAPI: only the Windows user who encrypted the secret can decrypt it, and only on the same machine
$secureSecret = Get-Content (Join-Path $PSScriptRoot $config.secretFile) | ConvertTo-SecureString
$secretAccessKey = [Net.NetworkCredential]::new("", $secureSecret).Password

# PutObjectTagging replaces the whole tag set, so all other tags are removed
$tagBody = "<Tagging><TagSet><Tag><Key>" + $tagKey + "</Key><Value>" + $tagValue + "</Value></Tag></TagSet></Tagging>"

$sha256 = [System.Security.Cryptography.SHA256]::Create()
$md5 = [System.Security.Cryptography.MD5]::Create()

$client = [System.Net.Http.HttpClient]::new()
# .NET Framework otherwise sends "Expect: 100-continue" on PUT, which some S3 gateways handle badly
$client.DefaultRequestHeaders.ExpectContinue = $false

$connectionTarget = $config.endpoint + " bucket " + $config.bucket
try {
    $response = Send-S3Request "GET" ("/" + $config.bucket + "/") "list-type=2&max-keys=1" ""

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
$deleteErrorCount = 0

foreach ($key in $keys) {
    try {
        $encodedKey = ($key.Split("/") | ForEach-Object { [Uri]::EscapeDataString($_) }) -join "/"
        $response = Send-S3Request "PUT" ("/" + $config.bucket + "/" + $encodedKey) "tagging=" $tagBody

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
            continue
        }
    } catch {
        $errorCount++
        Write-Log ("[TAGGING] " + $key + " failed: " + $_.Exception.GetBaseException().Message)
        continue
    }

    $jsonKey = [System.IO.Path]::ChangeExtension($key, ".json")
    # a .json entry in the list would otherwise delete the file that was just tagged
    if ($jsonKey -eq $key) {
        continue
    }

    try {
        $encodedJsonKey = ($jsonKey.Split("/") | ForEach-Object { [Uri]::EscapeDataString($_) }) -join "/"
        $jsonUri = "/" + $config.bucket + "/" + $encodedJsonKey

        # DELETE also returns success for missing objects, so HEAD decides whether there is anything to delete and log
        $response = Send-S3Request "HEAD" $jsonUri "" ""

        if ($response.IsSuccessStatusCode) {
            $response = Send-S3Request "DELETE" $jsonUri "" ""

            if ($response.IsSuccessStatusCode) {
                Write-Log ("[DELETE] " + $jsonKey + " successful")
            } else {
                $deleteErrorCount++
                $responseBody = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $errorCode = ""
                if ($responseBody -match "<Code>(.+?)</Code>") {
                    $errorCode = $Matches[1]
                }
                Write-Log ("[DELETE] " + $jsonKey + " failed: " + [int]$response.StatusCode + " " + $errorCode)
            }
        } elseif ([int]$response.StatusCode -ne 404) {
            $deleteErrorCount++
            Write-Log ("[DELETE] " + $jsonKey + " failed: " + [int]$response.StatusCode)
        }
    } catch {
        $deleteErrorCount++
        Write-Log ("[DELETE] " + $jsonKey + " failed: " + $_.Exception.GetBaseException().Message)
    }
}

$successCount = $keys.Count - $errorCount
Write-Output ("Tagged " + $successCount + "/" + $keys.Count + " files successfully")
if ($errorCount -gt 0 -or $deleteErrorCount -gt 0) {
    exit 1
}
