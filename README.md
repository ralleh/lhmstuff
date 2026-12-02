# Install

Create s3_secret.txt by running in PowerShell:

>$secure = Read-Host "Secret Access Key" -AsSecureString

and

>ConvertFrom-SecureString -SecureString $secure | Set-Content s3_secret.txt

# Usage

Create file_list.txt and list all files. Paths relate from specified bucket

# Run

>powershell -ExecutionPolicy Bypass -File .\s3_set_tag.ps1 .\file_list.txt
