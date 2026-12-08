# Backup retention.
# 28 days works only on Managed, Production-type environments; sandboxes stay at 7 days.

Add-PowerAppsAccount

# Find environment IDs
Get-AdminPowerAppEnvironment | Select-Object DisplayName, EnvironmentName

# Set 28 days (repeat per environment). Expect "Code 200 / Description OK".
Set-AdminPowerAppEnvironmentBackupRetentionPeriod -EnvironmentName '<Environment ID>' -NewBackupRetentionPeriodInDays 28

# Dataverse auditing (180 days, Log access, Read logs) is set in the admin center:
# Environment > Settings > Audit and logs > Audit settings.
