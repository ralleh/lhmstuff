# Install

Create s3_secret.txt by running in PowerShell:

>$secure = Read-Host "Secret Access Key" -AsSecureString

and

>ConvertFrom-SecureString -SecureString $secure | Set-Content s3_secret.txt
