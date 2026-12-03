# Install

Create s3_secret.txt by running in PowerShell:

>$secure = Read-Host "Secret Access Key" -AsSecureString

and

>ConvertFrom-SecureString -SecureString $secure | Set-Content s3_secret.txt

# Usage

Create file_list.txt with one file per line. Paths are relative to the root of the bucket specified in s3_config.json (no leading slash).

# Run

>.\s3_set_tag.ps1

if needed add `powershell -ExecutionPolicy Bypass -File`
