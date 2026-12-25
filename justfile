# Local development task runner for security-news. Run `just` to list recipes.
#
# Install just with either:
#   brew install just
#   uv tool install rust-just
#
# The terraform recipes wrap the LibreDevOpsHelpers engine functions so local work mirrors the
# libre-devops/terraform-azure action: the same fmt, validate, tflint and trivy gates, the same
# remote azurerm backend, and the same storage firewall open-before close-after dance. They read
# the state coordinates from the environment the tenant bootstrap publishes:
#   $env:TFSTATE_RESOURCE_GROUP, $env:TFSTATE_STORAGE_ACCOUNT, $env:TFSTATE_BLOB_CONTAINER
# Authenticate first with `az login`. A local .env file next to this justfile is loaded too.
#
# The feed recipes need no credentials at all, except the Message Center, which borrows your Azure
# CLI token. Every other source is a public feed.

set shell := ["pwsh", "-NoProfile", "-Command"]
set dotenv-load

workspace := env_var_or_default("TF_WORKSPACE", "prd")

# The backend key is pinned rather than left to the helper's auto-computed one. That key is derived
# from the folder layout, which resolves differently on a runner (where GitHub nests the repo
# inside a directory of the same name) than on a laptop. An auto key would quietly give local and
# CI two separate states, and therefore two application registrations.
state_key := "security-news-message-center.tfstate"

# List available recipes.
default:
    just --list

# Install or force-update LibreDevOpsHelpers (the engine the terraform recipes wrap) from PSGallery.
update-ldo-pwsh:
    if (Get-Module -ListAvailable LibreDevOpsHelpers) { Update-Module LibreDevOpsHelpers -Force; Write-Host 'Updated LibreDevOpsHelpers to the latest from PSGallery.' } else { Install-Module LibreDevOpsHelpers -Scope CurrentUser -Force -AllowClobber; Write-Host 'Installed LibreDevOpsHelpers from PSGallery.' }

# --- Terraform ----------------------------------------------------------------------------

# Format every Terraform file in place.
fmt:
    terraform fmt -recursive

# Offline gates for the stack: format check, validate, tflint, trivy. No cloud access needed.
validate:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Import-Module LibreDevOpsHelpers -Force
    Set-LdoLogFormat -Format Text
    Clear-LdoFinding
    Invoke-LdoTerraformFmtCheck -CodePath ./terraform
    terraform -chdir=terraform init -backend=false -input=false | Out-Null
    Invoke-LdoTerraformValidate -CodePath ./terraform
    Invoke-LdoTfLint -CodePath ./terraform
    Invoke-LdoTrivy -CodePath ./terraform
    Show-LdoFindingsSummary

# Trivy config scan only, gating on HIGH and CRITICAL like the action does.
scan:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Import-Module LibreDevOpsHelpers -Force
    Set-LdoLogFormat -Format Text
    Clear-LdoFinding
    Invoke-LdoTrivy -CodePath ./terraform
    Show-LdoFindingsSummary

# Plan against the real remote state. Read only: safe to run any time.
plan:
    just _run plan {{ workspace }}

# Apply against the real remote state. Prefer the pipeline (`just dispatch`) for anything shared.
apply:
    just _run apply {{ workspace }}

# Show the stack outputs, including the consent command and the gh variable commands.
output:
    just _run output {{ workspace }}

# Shared terraform driver: firewall the state account open, run, close it again whatever happens.
_run op ws:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Import-Module LibreDevOpsHelpers -Force
    Set-LdoLogFormat -Format Text
    Set-LdoTraceContext -Generate
    Clear-LdoFinding

    $rg = $env:TFSTATE_RESOURCE_GROUP
    $sa = $env:TFSTATE_STORAGE_ACCOUNT
    $cn = $env:TFSTATE_BLOB_CONTAINER
    if (-not ($rg -and $sa -and $cn)) {
        throw 'Set TFSTATE_RESOURCE_GROUP, TFSTATE_STORAGE_ACCOUNT and TFSTATE_BLOB_CONTAINER (the values the tenant bootstrap publishes).'
    }

    $path = './terraform'
    $added = $false
    try {
        Add-LdoStorageCurrentIpRule -ResourceGroup $rg -StorageAccountName $sa
        $added = $true

        Invoke-LdoTerraformInit -CodePath $path -InitArgs @(
            '-reconfigure',
            "-backend-config=resource_group_name=$rg",
            "-backend-config=storage_account_name=$sa",
            "-backend-config=container_name=$cn",
            "-backend-config=key={{ state_key }}"
        )
        Invoke-LdoTerraformWorkspaceSelect -CodePath $path -WorkspaceName '{{ ws }}'

        switch ('{{ op }}') {
            'output' {
                terraform -chdir=terraform output
            }
            default {
                Invoke-LdoTerraformFmtCheck -CodePath $path
                Invoke-LdoTerraformValidate -CodePath $path
                Invoke-LdoTfLint -CodePath $path
                Invoke-LdoTrivy -CodePath $path
                Invoke-LdoTerraformPlan -CodePath $path
                Show-LdoFindingsSummary
                if ('{{ op }}' -eq 'apply') {
                    Invoke-LdoTerraformApply -CodePath $path -SkipApprove
                }
            }
        }
    }
    finally {
        if ($added) { Remove-LdoStorageCurrentIpRule -ResourceGroup $rg -StorageAccountName $sa }
    }

# Run the pipeline instead of applying locally. This is the preferred path for a shared change.
dispatch:
    gh workflow run terraform.yml --repo libre-devops/security-news -f apply=true

# --- Message Center identity --------------------------------------------------------------

# Print the one-off tenant-wide admin consent command (needs AppRoleAssignment.ReadWrite.All).
consent:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Write-Host 'Run this once, as someone holding AppRoleAssignment.ReadWrite.All:' -ForegroundColor Cyan
    just _run output {{ workspace }} | Select-String -Pattern 'az rest'

# Publish the client and tenant ids as repository Actions VARIABLES (neither is a secret).
publish-vars:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $clientId = (terraform -chdir=terraform output -raw application_client_id)
    $tenantId = (terraform -chdir=terraform output -raw tenant_id)
    gh variable set MESSAGE_CENTER_CLIENT_ID --repo libre-devops/security-news --body $clientId
    gh variable set MESSAGE_CENTER_TENANT_ID --repo libre-devops/security-news --body $tenantId
    Write-Host 'Published MESSAGE_CENTER_CLIENT_ID and MESSAGE_CENTER_TENANT_ID.' -ForegroundColor Green

# --- Feeds ---------------------------------------------------------------------------------

# Regenerate data/ in place, as the scheduled job does (az login first, for the Message Center).
feeds:
    uv run --no-project --with-requirements scripts/requirements.txt python scripts/fetch_feeds.py

# Same, but into a scratch directory, so the committed data files are left alone.
feeds-dry:
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("security-news-" + [guid]::NewGuid())
    try {
        uv run --no-project --with-requirements scripts/requirements.txt python scripts/fetch_feeds.py --out $scratch
        $code = $LASTEXITCODE
    }
    finally {
        Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
    exit $code

# With no options it prints every item and writes nothing. It takes the script's own as well:
# `just feeds-local --only sentinel,msrc --dry-run`, or `just feeds-local --out /tmp/feeds`.
# Run the pipeline on the public feeds only, with no way to a tenant.
[positional-arguments]
feeds-local *options="--dry-run":
    #!/usr/bin/env pwsh
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    # The Message Center takes a token from this variable, then from the Azure CLI. An empty
    # folder for the CLI has no login in it, so the script skips that source.
    $env:MESSAGE_CENTER_ACCESS_TOKEN = $null
    $env:AZURE_CONFIG_DIR = Join-Path ([System.IO.Path]::GetTempPath()) ("security-news-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $env:AZURE_CONFIG_DIR | Out-Null
    try {
        uv run --no-project --with-requirements scripts/requirements.txt python scripts/fetch_feeds.py @args
        $code = $LASTEXITCODE
    }
    finally {
        Remove-Item $env:AZURE_CONFIG_DIR -Recurse -Force -ErrorAction SilentlyContinue
    }
    exit $code

# Run the Python tests. They need no network and no login.
test-py:
    uv run --no-project --with-requirements scripts/requirements.txt python -m unittest discover -s tests

# Format the Python with the pinned black, in place.
py-fmt:
    uv run --no-project --with-requirements scripts/requirements-dev.txt black scripts tests

# Check the Python's format with the same black.
py-check:
    uv run --no-project --with-requirements scripts/requirements-dev.txt black --check scripts tests

# --- Site ----------------------------------------------------------------------------------

# Serve the site locally at http://localhost:8000 for a quick look before pushing.
serve:
    python3 -m http.server 8000

# --- House style ---------------------------------------------------------------------------

# List every break of the wording rules in AI.md. Fails on an error: a dash, a curly quote, an attribution.
prose:
    node scripts/check-prose.mjs

# Run the Node tests: the wording check's own tests, and that no file breaks a hard rule.
test:
    node --test "scripts/tests/*.test.mjs"

# Everything that can run offline: the tests, the Python format check and the Terraform gates.
check: test test-py py-check validate
