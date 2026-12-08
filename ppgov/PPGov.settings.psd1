# PPGov settings
# Values here are used when the matching parameter is not passed to Invoke-PPGovAssessment.ps1.
# A parameter on the command line always wins over the value in this file.

@{
    # Entra ID tenant (Directory) ID and the Application (client) ID of the app registration
    TenantId          = '00000000-0000-0000-0000-000000000000'
    ClientId          = '00000000-0000-0000-0000-000000000000'

    # Title shown at the top of the dashboard and in the browser tab
    ReportTitle       = 'Power Platform Governance'

    # Where the dated output folders are created. Leave empty to use the Output folder next to the scripts.
    OutputRoot        = ''

    # Read Dataverse in each environment (agents, users and roles, solutions, audit, run history)
    IncludeDataverse  = $true

    # Read the share list of every app (finds apps shared with Everyone). One call per app.
    IncludeAppShares  = $true

    # Report thresholds
    InactiveDays      = 90
    HighlySharedUsers = 20
    RunHistoryDays    = 30

    # Number of flow definitions read at the same time
    Throttle          = 8
}
