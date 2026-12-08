# Export the users of each environment that is bound to a security group (periodic access review, the guide).
# Run in Windows PowerShell 5.1 with Microsoft.PowerApps.Administration.PowerShell, or in Azure Cloud Shell
# (Azure PowerShell sign-in with user credentials can be blocked by Conditional Access; Cloud Shell works).
# Read-only.

param(
    # Environment IDs to export (admin center > Environments > environment > Environment ID).
    [string[]]$EnvIds = @('<environment ID 1>', '<environment ID 2>'),
    [string]$OutFile = 'C:\temp\AllEnvironmentUsers.csv'
)

Add-PowerAppsAccount

# List all environments with their IDs, to fill $EnvIds:
# Get-AdminPowerAppEnvironment | Select-Object DisplayName, EnvironmentName

$AllUsers = foreach ($id in $EnvIds) {
    Get-AdminPowerAppEnvironmentUser -EnvironmentName $id |
        Select-Object @{N = 'EnvironmentId'; E = { $id } }, DisplayName, Email, IsAdmin, UserType
}

$AllUsers | Export-Csv -Path $OutFile -NoTypeInformation
Write-Host "Exported $(@($AllUsers).Count) rows to $OutFile"
