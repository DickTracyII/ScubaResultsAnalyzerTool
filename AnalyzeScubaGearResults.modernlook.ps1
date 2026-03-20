<#
.SYNOPSIS
    Analyzes ScubaGear results and generates a comprehensive remediation report.

.DESCRIPTION
    This script parses ScubaGear results.json files, identifies policy failures,
    and generates a rich HTML report with detailed remediation steps and recommendations.

    The script provides:
    - Visual dashboard with compliance summary
    - Detailed failure analysis with root cause identification
    - Step-by-step remediation instructions
    - Policy-specific guidance from baseline documentation
    - Exemption recommendations where applicable

.PARAMETER ResultsPath
    Path to the ScubaGear results.json file

.PARAMETER OutputPath
    Path for the output HTML report (default: ScubaGearResultsAnalysisReport.html in the same directory as ResultsPath)

.EXAMPLE
    .\AnalyzeScubaGearResults.ps1 -ResultsPath ".\ScubaResults_6383cc88-de2c-4ae2.json"

.EXAMPLE
    .\AnalyzeScubaGearResults.ps1 -ResultsPath ".\ScubaResults_6383cc88-de2c-4ae2.json" -OutputPath ".\Reports\Assessment.html"

.NOTES
    Author: Dick Tracy & Micheal Hicks
    Date: March 20, 2026
    Version: 1.3 (modnern look)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ResultsPath,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ""
)

function Get-UserDisplayName {
    param(
        [Parameter(Mandatory = $true)]
        [string]$UserId,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Results
    )

    # Try to find user in the results
    if ($Results.PSObject.Properties.Name -contains 'privileged_users') {
        $user = $Results.privileged_users | Where-Object { $_.Id -eq $UserId }
        if ($user) {
            return $user.DisplayName
        }
    }

    # Return just the ID if name not found
    return $UserId.Substring(0, 8) + "..."
}

function Get-ExclusionsFromIssues {
    param(
        [Parameter(Mandatory = $false)]
        [AllowEmptyCollection()]
        [array]$Issues = @()
    )

    $exclusions = @{
        Users = @()
        Groups = @()
    }

    foreach ($issue in $Issues) {
        # Parse excluded users: "Policy has X excluded user(s)|DETAILS:User IDs: guid1, guid2|SUGGESTION:..."
        if ($issue -match "excluded user.*\|DETAILS:User IDs:\s*([^|]+)") {
            $userIds = $matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
            $exclusions.Users += $userIds
        }

        # Parse excluded groups: "Policy has X excluded group(s)|DETAILS:Group IDs: guid1, guid2|SUGGESTION:..."
        if ($issue -match "excluded group.*\|DETAILS:Group IDs:\s*([^|]+)") {
            $groupIds = $matches[1] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
            $exclusions.Groups += $groupIds
        }
    }

    # Deduplicate
    $exclusions.Users = $exclusions.Users | Select-Object -Unique
    $exclusions.Groups = $exclusions.Groups | Select-Object -Unique

    return $exclusions
}

function Build-YamlExclusionsBlock {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControlId,

        [Parameter(Mandatory = $false)]
        [AllowEmptyString()]
        [string]$Description = "",

        [Parameter(Mandatory = $false)]
        [array]$ExcludedUsers = @(),

        [Parameter(Mandatory = $false)]
        [array]$ExcludedGroups = @()
    )

    # Build YAML structure
    $yaml = "Aad:`n"
    if ($Description) {
        $yaml += "  # $Description`n"
    }
    $yaml += "  $($ControlId):`n"
    $yaml += "    CapExclusions:`n"

    # Only add Users section if there are excluded users
    if ($ExcludedUsers.Count -gt 0) {
        $yaml += "      Users:`n"
        foreach ($userId in $ExcludedUsers) {
            $yaml += "        - $userId`n"
        }
    }

    # Only add Groups section if there are excluded groups
    if ($ExcludedGroups.Count -gt 0) {
        $yaml += "      Groups:`n"
        foreach ($groupId in $ExcludedGroups) {
            $yaml += "        - $groupId`n"
        }
    }

    # If no exclusions at all, show empty structure with comment
    if ($ExcludedUsers.Count -eq 0 -and $ExcludedGroups.Count -eq 0) {
        $yaml += "      # No exclusions found. Add Users or Groups arrays if needed.`n"
    }

    return $yaml
}

function Get-ValidationSchema {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControlId,

        [Parameter(Mandatory = $false)]
        [PSCustomObject]$ConfigSchema
    )

    if (-not $ConfigSchema) {
        return $null
    }

    # Search through all product baselines for matching control
    foreach ($product in @('aad', 'exo', 'defender', 'powerbi', 'powerplatform', 'sharepoint', 'teams')) {
        if ($ConfigSchema.baselineValidations.PSObject.Properties.Name -contains $product) {
            $baseline = $ConfigSchema.baselineValidations.$product | Where-Object { $_.id -eq $ControlId }
            if ($baseline) {
                return $baseline
            }
        }
    }

    return $null
}

function Test-PolicyRequirement {
    param(
        [Parameter(Mandatory = $true)]
        $Policy,

        [Parameter(Mandatory = $true)]
        [string]$SchemaPath,

        [Parameter(Mandatory = $true)]
        $ExpectedValue,

        [Parameter(Mandatory = $true)]
        [string]$FriendlyName
    )

    $issues = @()

    # Map schema path to actual policy JSON path
    # Schema uses camelCase (e.g., "conditions.users.includeUsers")
    # Policy JSON uses PascalCase (e.g., "Conditions.Users.IncludeUsers")
    $pathParts = $SchemaPath -split '\.'
    $actualPath = @()

    foreach ($part in $pathParts) {
        # Convert camelCase to PascalCase for JSON navigation
        $pascalPart = $part.Substring(0,1).ToUpper() + $part.Substring(1)
        $actualPath += $pascalPart
    }

    # Navigate to the property in the policy
    $currentValue = $Policy
    $currentPath = ""

    foreach ($part in $actualPath) {
        $currentPath = if ($currentPath) { "$currentPath.$part" } else { $part }

        if ($null -eq $currentValue) {
            return @{
                Meets = $false
                Issues = @("ERROR: Property path is null at: $currentPath")
            }
        }

        if ($currentValue.PSObject.Properties.Name -contains $part) {
            $currentValue = $currentValue.$part
        } else {
            return @{
                Meets = $false
                Issues = @("Missing required property: $FriendlyName")
            }
        }
    }

    $meets = $true

    # Compare values based on type
    if ($ExpectedValue -is [array]) {
        # Expected value is an array - check if policy value contains all required items
        if ($null -eq $currentValue) {
            return @{
                Meets = $false
                Issues = @("ERROR: $FriendlyName is null (expected: $($ExpectedValue -join ', '))")
            }
        }

        $missing = @()
        foreach ($item in $ExpectedValue) {
            if ($currentValue -notcontains $item) {
                $missing += $item
            }
        }

        if ($missing.Count -gt 0) {
            $meets = $false
            $friendlyMissing = $missing -join ', '
            $issues += "ERROR: $FriendlyName missing required value(s): $friendlyMissing"
        }
    }
    elseif ($ExpectedValue -is [PSCustomObject] -or $ExpectedValue -is [hashtable]) {
        # Expected value is an object - recursively check nested properties
        foreach ($prop in $ExpectedValue.PSObject.Properties) {
            $nestedSchemaPath = "$SchemaPath.$($prop.Name)"
            $nestedFriendlyName = "$FriendlyName > $($prop.Name)"
            $nestedResult = Test-PolicyRequirement -Policy $Policy -SchemaPath $nestedSchemaPath -ExpectedValue $prop.Value -FriendlyName $nestedFriendlyName
            if (-not $nestedResult.Meets) {
                $meets = $false
                $issues += $nestedResult.Issues
            }
        }
    }
    else {
        # Simple value comparison
        if ($currentValue -ne $ExpectedValue) {
            $meets = $false
            $issues += "ERROR: $FriendlyName`: Expected '$ExpectedValue', Found '$currentValue'"
        }
    }

    return @{
        Meets = $meets
        Issues = $issues
    }
}

function Get-FriendlyRequirementName {
    param([string]$Path)

    # Load friendly names from ConfigSchema if not already loaded
    if (-not $script:FriendlyNamesCache) {
        try {
            $configSchemaContent = Get-Content -Path $script:ConfigSchemaPath -Raw | ConvertFrom-Json
            if ($configSchemaContent.RequirementFriendlyNames.default) {
                $script:FriendlyNamesCache = $configSchemaContent.RequirementFriendlyNames.default
            } else {
                # Fallback to empty hashtable if not found in schema
                $script:FriendlyNamesCache = @{}
            }
        } catch {
            Write-Warning "Could not load friendly names from schema: $_"
            $script:FriendlyNamesCache = @{}
        }
    }

    if ($script:FriendlyNamesCache.PSObject.Properties.Name -contains $Path) {
        return $script:FriendlyNamesCache.$Path
    }

    return $Path
}

function Get-PolicyAnalysis {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ControlId,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Results,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Control,

        [Parameter(Mandatory = $false)]
        [PSCustomObject]$ConfigSchema
    )

    $allPoliciesData = @()
    $issues = @()

    # Get validation schema for this control
    $validationSchema = Get-ValidationSchema -ControlId $ControlId -ConfigSchema $ConfigSchema

    # Check if this is a CA policy related control
    $isCAPolicyControl = $Control.Details -like "*conditional access policy*"

    # Get CA policies from results - they're in the Raw section
    if ($Results.Raw.PSObject.Properties.Name -contains 'conditional_access_policies') {
        $caPolicies = $Results.Raw.conditional_access_policies

        # If we have a validation schema, use it dynamically
        if ($validationSchema -and $validationSchema.validationLogic.type -eq 'conditionalAccessPolicy') {
            $requirements = $validationSchema.validationLogic.requirements

            # Find matching policies using basic state check
            $matchingPolicies = $caPolicies | Where-Object { $_.State -eq 'enabled' }

            if ($matchingPolicies) {
                foreach ($policy in $matchingPolicies) {
                    $policyIssues = @()
                    $meetsCriteria = $true

                    # Validate each requirement dynamically using the schema
                    foreach ($reqProperty in $requirements.PSObject.Properties) {
                        $reqPath = $reqProperty.Name
                        $reqValue = $reqProperty.Value
                        $friendlyName = Get-FriendlyRequirementName -Path $reqPath

                        $validationResult = Test-PolicyRequirement -Policy $policy -SchemaPath $reqPath -ExpectedValue $reqValue -FriendlyName $friendlyName

                        if (-not $validationResult.Meets) {
                            $meetsCriteria = $false
                            foreach ($issue in $validationResult.Issues) {
                                $policyIssues += $issue
                            }
                        }
                    }

                    # Check for exclusions based on schema configuration
                    if ($validationSchema.buildInstructions.PSObject.Properties.Name -contains 'exclusionHandling') {
                        $exclusionConfig = $validationSchema.buildInstructions.exclusionHandling

                        # Handle array format: ["conditions.users.excludeUsers", "conditions.users.excludeGroups"]
                        if ($exclusionConfig -is [array]) {
                            foreach ($exclusionPath in $exclusionConfig) {
                                # Map schema path to policy property
                                $pathParts = $exclusionPath -split '\.'
                                $pascalParts = $pathParts | ForEach-Object { $_.Substring(0,1).ToUpper() + $_.Substring(1) }

                                # Navigate to the exclusion property
                                $currentValue = $policy
                                foreach ($part in $pascalParts) {
                                    if ($currentValue.PSObject.Properties.Name -contains $part) {
                                        $currentValue = $currentValue.$part
                                    } else {
                                        $currentValue = $null
                                        break
                                    }
                                }

                                if ($currentValue -and $currentValue.Count -gt 0) {
                                    $exclusionType = if ($exclusionPath -like '*excludeUsers') { 'user' }
                                                    elseif ($exclusionPath -like '*excludeGroups') { 'group' }
                                                    elseif ($exclusionPath -like '*excludeRoles') { 'role' }
                                                    else { 'item' }

                                    $policyIssues += "WARNING: Policy has $($currentValue.Count) excluded ${exclusionType}(s)|DETAILS:$([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ToTitleCase($exclusionType)) IDs: $($currentValue -join ', ')|SUGGESTION:$(if ($exclusionType -eq 'user') { 'If justified (break-glass accounts): Add to CapExclusions in ScubaConfig' } else { 'Review if these exclusions are justified and documented' })"
                                    $meetsCriteria = $false
                                }
                            }
                        }
                        # Handle object format: { supportsUserExclusions: true, exclusionUserField: "...", ... }
                        elseif ($exclusionConfig -is [PSCustomObject] -or $exclusionConfig -is [hashtable]) {
                            if ($exclusionConfig.supportsUserExclusions -eq $true -and $exclusionConfig.PSObject.Properties.Name -contains 'exclusionUserField') {
                                $exclusionPath = $exclusionConfig.exclusionUserField
                                $pathParts = $exclusionPath -split '\.'
                                $pascalParts = $pathParts | ForEach-Object { $_.Substring(0,1).ToUpper() + $_.Substring(1) }

                                $currentValue = $policy
                                foreach ($part in $pascalParts) {
                                    if ($currentValue.PSObject.Properties.Name -contains $part) {
                                        $currentValue = $currentValue.$part
                                    } else {
                                        $currentValue = $null
                                        break
                                    }
                                }

                                if ($currentValue -and $currentValue.Count -gt 0) {
                                    $policyIssues += "WARNING: Policy has $($currentValue.Count) excluded user(s)|DETAILS:User IDs: $($currentValue -join ', ')|SUGGESTION:If justified (break-glass accounts): Add to CapExclusions in ScubaConfig"
                                    $meetsCriteria = $false
                                }
                            }

                            if ($exclusionConfig.supportsGroupExclusions -eq $true -and $exclusionConfig.PSObject.Properties.Name -contains 'exclusionGroupField') {
                                $exclusionPath = $exclusionConfig.exclusionGroupField
                                $pathParts = $exclusionPath -split '\.'
                                $pascalParts = $pathParts | ForEach-Object { $_.Substring(0,1).ToUpper() + $_.Substring(1) }

                                $currentValue = $policy
                                foreach ($part in $pascalParts) {
                                    if ($currentValue.PSObject.Properties.Name -contains $part) {
                                        $currentValue = $currentValue.$part
                                    } else {
                                        $currentValue = $null
                                        break
                                    }
                                }

                                if ($currentValue -and $currentValue.Count -gt 0) {
                                    $policyIssues += "WARNING: Policy has $($currentValue.Count) excluded group(s)|DETAILS:Group IDs: $($currentValue -join ', ')|SUGGESTION:Review if these exclusions are justified and documented"
                                    $meetsCriteria = $false
                                }
                            }
                        }
                    }

                    # Only add policies that are actually relevant to this specific control
                    # A policy is relevant if it has the UNIQUE characteristics of this control
                    $hasRelevantConfig = $false

                    # Priority 1: Check for UNIQUE conditions first (most specific)
                    if ($requirements.PSObject.Properties.Name -contains 'conditions') {
                        # Client App Types - very specific to legacy auth blocking
                        if ($requirements.conditions.PSObject.Properties.Name -contains 'clientAppTypes') {
                            $requiredTypes = $requirements.conditions.clientAppTypes
                            $matchingTypes = 0
                            if ($policy.Conditions.ClientAppTypes) {
                                foreach ($type in $requiredTypes) {
                                    if ($policy.Conditions.ClientAppTypes -contains $type) {
                                        $matchingTypes++
                                    }
                                }
                            }
                            # Policy must have ALL required client app types to be relevant
                            if ($matchingTypes -eq $requiredTypes.Count) {
                                $hasRelevantConfig = $true
                            }
                        }

                        # User Risk Levels - specific to risk-based policies
                        if ($requirements.conditions.PSObject.Properties.Name -contains 'userRiskLevels') {
                            if ($policy.Conditions.UserRiskLevels) {
                                foreach ($level in $requirements.conditions.userRiskLevels) {
                                    if ($policy.Conditions.UserRiskLevels -contains $level) {
                                        $hasRelevantConfig = $true
                                        break
                                    }
                                }
                            }
                        }

                        # Sign-in Risk Levels - specific to sign-in risk policies
                        if ($requirements.conditions.PSObject.Properties.Name -contains 'signInRiskLevels') {
                            if ($policy.Conditions.SignInRiskLevels) {
                                foreach ($level in $requirements.conditions.signInRiskLevels) {
                                    if ($policy.Conditions.SignInRiskLevels -contains $level) {
                                        $hasRelevantConfig = $true
                                        break
                                    }
                                }
                            }
                        }
                    }

                    # Priority 2: If no unique conditions, check for unique grant controls
                    if (-not $hasRelevantConfig -and $requirements.PSObject.Properties.Name -contains 'grantControls') {
                        # Authentication Strength - very specific
                        if ($requirements.grantControls.PSObject.Properties.Name -contains 'authenticationStrength') {
                            if ($policy.GrantControls.AuthenticationStrength.Id -eq $requirements.grantControls.authenticationStrength.id) {
                                $hasRelevantConfig = $true
                            }
                        }
                    }

                    # Only add this policy if it's relevant to the control
                    if ($hasRelevantConfig) {
                        $allPoliciesData += @{
                            DisplayName = $policy.DisplayName
                            Id = $policy.Id
                            State = $policy.State
                            Found = $true
                            MeetsCriteria = $meetsCriteria
                            Issues = $policyIssues
                            IncludedRoles = if ($policy.Conditions.Users.IncludeRoles) { $policy.Conditions.Users.IncludeRoles.Count } else { $null }
                        }
                    }
                }
            }
        }
    }  # End if conditional_access_policies exists

    # Consolidate all policy issues into a single issues array
    foreach ($policyData in $allPoliciesData) {
        if ($policyData.Issues.Count -gt 0) {
            $issues += $policyData.Issues
        }
    }

    return @{
        AllPolicies = $allPoliciesData
        PolicyData = if ($allPoliciesData.Count -gt 0) { $allPoliciesData[0] } else { $null }  # Keep first for backward compatibility
        Issues = $issues
        TotalPoliciesFound = $allPoliciesData.Count
    }
}

function Get-FailureRootCause {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Control,

        [Parameter(Mandatory = $false)]
        [PSCustomObject]$PolicyInfo,

        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Results,

        [Parameter(Mandatory = $false)]
        [PSCustomObject]$ConfigSchema
    )

    $analysis = @{
        RootCause = ""
        MissingSettings = @()
        Recommendations = @()
        RequiresAction = ""
        PolicyDetails = $null
        AllPolicies = @()
        TotalPoliciesFound = 0
    }

    # Analyze actual policies in the results
    $policyAnalysis = Get-PolicyAnalysis -ControlId $Control.'Control ID' -Results $Results -Control $Control -ConfigSchema $ConfigSchema

    if ($policyAnalysis.PolicyData) {
        $analysis.PolicyDetails = $policyAnalysis.PolicyData
    }

    # Save all policies info for multi-policy display
    if ($policyAnalysis.AllPolicies) {
        $analysis.AllPolicies = $policyAnalysis.AllPolicies
        $analysis.TotalPoliciesFound = $policyAnalysis.TotalPoliciesFound
    }

    # Analyze based on result type
    switch ($Control.Result) {
        "Error" {
            if ($Control.Details -like "*Get-MgBetaIdentityConditionalAccessPolicy*") {
                # Check if policy actually exists in the data
                if ($policyAnalysis.PolicyData -and $policyAnalysis.PolicyData.Found) {
                    $analysis.RootCause = "WARNING: Policy Exists BUT Has Configuration Issues"
                    $analysis.RequiresAction = "FIX_POLICY"
                    $analysis.Recommendations += "Policy found: '$($policyAnalysis.PolicyData.DisplayName)'"
                    $analysis.Recommendations += "Policy ID: $($policyAnalysis.PolicyData.Id)"

                    if ($policyAnalysis.Issues.Count -gt 0) {
                        $analysis.MissingSettings = $policyAnalysis.Issues
                    }
                } else {
                    $analysis.RootCause = "ERROR: Conditional Access Policy Missing"
                    $analysis.RequiresAction = "CREATE_POLICY"
                    $analysis.Recommendations += "No Conditional Access policy exists for this control"
                    $analysis.Recommendations += "You need to create a new policy from scratch"
                }
            }
            else {
                $analysis.RootCause = "ERROR: Command Execution Error"
                $analysis.RequiresAction = "CHECK_PERMISSIONS"
                $analysis.Recommendations += "Error executing required PowerShell command"
                $analysis.Recommendations += "Verify Graph API permissions and connection"
            }
        }

        "Fail" {
            # Check if we found a policy with issues
            if ($policyAnalysis.PolicyData -and $policyAnalysis.PolicyData.Found) {
                $analysis.RootCause = "WARNING: Policy Exists BUT Failed Validation"
                $analysis.RequiresAction = "FIX_POLICY"

                if ($policyAnalysis.Issues.Count -gt 0) {
                    $analysis.MissingSettings = $policyAnalysis.Issues

                    # Add actionable recommendations based on issue type
                    if ($policyAnalysis.Issues -match "excluded user") {
                        $analysis.Recommendations += "Review excluded users to determine if they are justified: If exclusions are justified: Add user IDs to CapExclusions in a YAML file"
                        $analysis.Recommendations += "If exclusions are NOT justified: Remove them from the Conditional Access policy"
                    }
                    if ($policyAnalysis.Issues -match "excluded group") {
                        $analysis.Recommendations += "Review excluded groups  if they are justified: If exclusions are justified: Add group IDs to CapExclusions in a YAML file"
                        $analysis.Recommendations += "Document exclusion justification in your change management system"
                    }
                    if ($policyAnalysis.Issues -match "does not apply to 'All' users") {
                        $analysis.Recommendations += "Update policy scope to target 'All users' instead of specific users/groups"
                    }
                }
            } else {
                $analysis.RootCause = "WARNING: Policy Configuration Issue"
            }

            # Check if schema has remediation content for this control
            if ($validationSchema -and $validationSchema.PSObject.Properties.Name -contains 'remediationContent') {
                $remediationContent = $validationSchema.remediationContent

                # Check if the failure pattern matches
                if ($Control.Details -like $remediationContent.failurePattern) {
                    $analysis.RequiresAction = "UPDATE_SETTINGS"

                    # Add missing settings from schema
                    if ($remediationContent.PSObject.Properties.Name -contains 'missingSettings') {
                        foreach ($setting in $remediationContent.missingSettings) {
                            if (-not $analysis.MissingSettings) {
                                $analysis.MissingSettings = @()
                            }
                            $analysis.MissingSettings += $setting
                        }
                    }

                    # Add recommendations from schema
                    if ($remediationContent.PSObject.Properties.Name -contains 'recommendations') {
                        foreach ($rec in $remediationContent.recommendations) {
                            $analysis.Recommendations += $rec
                        }
                    }
                }
            }
        }

        "Warning" {
            $analysis.RootCause = "WARNING: Review Required"
            $analysis.RequiresAction = "REVIEW"
        }

        "N/A" {
            $analysis.RootCause = "INFO: Manual Verification Required"
            $analysis.RequiresAction = "MANUAL_CHECK"
            $analysis.Recommendations += "This control cannot be automatically validated"
            $analysis.Recommendations += "Manual review required - see baseline documentation"
        }
    }

    return $analysis
}

function ConvertTo-HtmlReport {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Results,

        [Parameter(Mandatory = $false)]
        [PSCustomObject]$ConfigSchema
    )

    $metadata = $Results.MetaData
    $summary = $Results.Summary.AAD
    $controls = $Results.Results.AAD

    # Calculate statistics
    $totalPolicies = $summary.Manual + $summary.Failures + $summary.Warnings + $summary.Errors + $summary.Passes
    $criticalIssues = $summary.Failures + $summary.Errors
    $complianceRate = if ($totalPolicies -gt 0) { [math]::Round(($summary.Passes / $totalPolicies) * 100, 1) } else { 0 }

    # Format report date with timezone
    $reportLocalTime = ([DateTime]$metadata.TimestampZulu).ToLocalTime()
    $reportDateFormatted = Get-Date $reportLocalTime -Format "MM/dd/yyyy HH:mm:ss"
    $tz = Get-TimeZone
    $timezoneName = if ($tz.IsDaylightSavingTime($reportLocalTime)) { $tz.DaylightName } else { $tz.StandardName }

    # Generate HTML
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ScubaGear Analysis Report - $($metadata.DisplayName)</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            background: #f5f7fa;
            padding: 0;
            margin: 0;
            line-height: 1.6;
            color: #2d3748;
        }

        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
            min-height: 100vh;
            overflow-x: hidden;
        }

        /* Ensure NOTHING can escape the container */
        .container::after {
            content: "";
            display: table;
            clear: both;
        }

        .header {
            background: linear-gradient(to bottom, #f7fafc 0%, #edf2f7 100%);
            color: #2d3748;
            padding: 40px 40px 28px 40px;
            border-bottom: none;
        }

        .header h1 {
            font-size: 1.875em;
            margin: 0 0 8px 0;
            font-weight: 600;
            color: #1a202c;
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .header .subtitle {
            font-size: 0.95em;
            color: #718096;
            font-weight: 400;
        }

        .tenant-info {
            display: flex;
            justify-content: space-around;
            background: linear-gradient(to bottom, #edf2f7 0%, #ffffff 100%);
            padding: 20px 20px 24px 20px;
            gap: 24px;
            flex-wrap: wrap;
            border-bottom: 2px solid #e2e8f0;
        }

        .tenant-info-item {
            text-align: center;
            padding: 4px 12px;
        }

        .tenant-info-item .label {
            font-size: 0.7em;
            color: #718096;
            margin-bottom: 4px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            font-weight: 600;
        }

        .tenant-info-item .value {
            font-size: 1em;
            font-weight: 600;
            color: #2d3748;
        }

        .dashboard {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 1px;
            background: #e2e8f0;
            border-bottom: 1px solid #e2e8f0;
        }

        .metric-card {
            background: white;
            padding: 24px 20px;
            text-align: center;
            transition: background-color 0.2s ease;
        }

        .metric-card:hover {
            background: #f7fafc;
        }

        .metric-card .number {
            font-size: 2.5em;
            font-weight: 700;
            margin: 0;
            line-height: 1;
        }

        .metric-card .label {
            font-size: 0.75em;
            color: #718096;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-top: 8px;
            font-weight: 600;
        }

        .metric-card.pass .number { color: #38a169; }
        .metric-card.fail .number { color: #e53e3e; }
        .metric-card.error .number { color: #dd6b20; }
        .metric-card.warning .number { color: #d69e2e; }
        .metric-card.manual .number { color: #718096; }

        .compliance-gauge {
            position: relative;
            width: 150px;
            height: 150px;
            margin: 20px auto;
        }

        .content {
            padding: 32px;
            width: 100%;
            max-width: 100%;
            box-sizing: border-box;
        }

        .section {
            margin-bottom: 40px;
            max-width: 100%;
        }

        .section-title {
            font-size: 1.5em;
            color: #2d3748;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e2e8f0;
            font-weight: 600;
        }

        .control-group {
            margin-bottom: 32px;
        }

        .group-header {
            background: #3182ce;
            color: white;
            padding: 16px 20px;
            font-size: 1.25em;
            font-weight: 600;
            border-bottom: 3px solid #2c5282;
        }

        .control-card {
            background: white;
            border: 1px solid #e2e8f0;
            margin-bottom: 1px;
        }

        .control-card.fail { border-left: 5px solid #c55a5a; }
        .control-card.error { border-left: 5px solid #c55a5a; }
        .control-card.warning { border-left: 5px solid #c5a832; }
        .control-card.pass { border-left: 5px solid #6bb56b; }

        .control-header {
            padding: 16px 20px;
            background: ;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            border-bottom: 1px solid #e2e8f0;
        }

        .control-title {
            flex: 1;
        }

        .control-id {
            font-size: 1.1em;
            font-weight: 600;
            color: #3182ce;
            margin-bottom: 4px;
        }

        .control-requirement {
            color: #4a5568;
            font-size: 0.95em;
            line-height: 1.5;
        }

        .status-badge {
            padding: 6px 16px;
            border-radius: 4px;
            font-weight: 600;
            font-size: 0.75em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .status-badge.pass { background: #38a169; color: white; }
        .status-badge.fail { background: #e53e3e; color: white; }
        .status-badge.error { background: #dd6b20; color: white; }
        .status-badge.warning { background: #d69e2e; color: white; }
        .status-badge.manual { background: #718096; color: white; }
        .status-badge.n\/a { background: #718096; color: white; }

        .control-details {
            padding: 24px;
            display: none;
            background: #fafafa;
            border-top: 1px solid #e2e8f0;
        }

        .control-details.expanded {
            display: block;
        }

        /* Prevent any element from exceeding container width */
        .container * {
            max-width: 100% !important;
            box-sizing: border-box !important;
        }

        /* Force all sections to stay within bounds */
        .container .content,
        .container .section,
        .container .control-card,
        .container .control-details {
            width: 100% !important;
            max-width: 100% !important;
            overflow: hidden !important;
            box-sizing: border-box !important;
            word-wrap: break-word !important;
            overflow-wrap: break-word !important;
            word-break: break-word !important;
        }

        details {
            max-width: 100%;
            box-sizing: border-box;
            overflow: hidden;
        }

        summary {
            max-width: 100%;
            box-sizing: border-box;
        }

        p, li, code, pre {
            max-width: 100%;
            word-wrap: break-word;
            overflow-wrap: break-word;
            overflow-x: auto;
        }

        ol, ul {
            max-width: 100%;
            padding-right: 20px;
        }

        .detail-section {
            margin-bottom: 24px;
            padding-left: 0;
            position: relative;
        }

        .detail-section h3 {
            color: #3182ce;
            margin-bottom: 16px;
            font-size: 1.1em;
            font-weight: 600;
            display: flex;
            align-items: center;
            padding-left: 0;
        }

        .detail-section h3::before {
            content: '';
            display: inline-block;
            width: 3px;
            height: 18px;
            background: #3182ce;
            margin-right: 10px;
            border-radius: 2px;
        }

        .info-box {
            background: #f8f9fa;
            padding: 16px 20px;
            border-radius: 4px;
            margin-bottom: 12px;
            border-left: 3px solid #cbd5e0;
            position: relative;
        }

        .info-box.error {
            background: #ffe5e5;
            border-left-color: #e53e3e;
            border-left-width: 4px;
        }

        .info-box.warning {
            background: #fff3cd;
            border-left-color: #d69e2e;
            border-left-width: 4px;
        }

        .info-box.success {
            background: #f0fff4;
            border-left-color: #cbd5e0;
        }

        /* Policy cards with visual hierarchy */
        .policy-card {
            margin: 12px 0 12px 24px;
            padding: 16px;
            border-radius: 4px;
            position: relative;
            border-left: 3px solid #cbd5e0;
        }

        /* Vertical connecting line for policy list */
        .policy-card::before {
            content: '';
            position: absolute;
            left: -24px;
            top: 0;
            bottom: -12px;
            width: 2px;
            background: #cbd5e0;
        }

        /* Last policy card - shorter line */
        .policy-card:last-of-type::before {
            bottom: 50%;
        }

        /* Horizontal connector to policy */
        .policy-card::after {
            content: '';
            position: absolute;
            left: -24px;
            top: 24px;
            width: 21px;
            height: 2px;
            background: #cbd5e0;
        }

        .policy-card.best-match {
            background: #f0fdf4;
            border-left-color: #38a169;
        }

        .policy-card.passing {
            background: #f0fff4;
            border-left-color: #38a169;
        }

        .policy-card.has-issues {
            background: #fff5f5;
            border-left-color: #ff4d4dff;
        }

        .policy-header {
            margin-bottom: 12px;
            padding-bottom: 8px;
            border-bottom: 1px solid rgba(255, 0, 0, 0.05);
        }

        .policy-details-list {
            margin: 8px 0 8px 16px;
            padding: 0;
            list-style: none;
        }

        .policy-details-list li {
            margin-bottom: 6px;
            padding-left: 16px;
            position: relative;
            font-size: 0.9em;
        }

        .policy-details-list li::before {
            content: '•';
            position: absolute;
            left: 0;
            color: #718096;
        }

        /* Issues section within policy card */
        .policy-issues {
            margin-top: 12px;
            padding: 12px;
            background: rgba(255, 243, 205, 0.5);
            border-radius: 4px;
            border-left: 2px solid #d69e2e;
        }

        .policy-issues-list {
            margin: 8px 0 0 12px;
            padding: 0;
            list-style: none;
        }

        .policy-issues-list > li {
            margin-bottom: 10px;
            padding-left: 8px;
            border-left: 2px solid #cbd5e0;
            padding-bottom: 8px;
        }

        .issue-details {
            margin-top: 6px;
            margin-left: 12px;
            padding: 6px 10px;
            background: white;
            border-radius: 3px;
            font-size: 0.85em;
            color: #4a5568;
        }

        .issue-suggestion {
            margin-top: 6px;
            padding: 8px 12px;
            background: #e3f2fd;
            border-left: 3px solid #3182ce;
            border-radius: 3px;
            font-size: 0.85em;
        }

        .best-match-badge {
            display: inline-block;
            background: linear-gradient(135deg, #38a169 0%, #2f855a 100%);
            color: white;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 0.75em;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 8px;
        }

        .remediation-steps {
            background: #f8f9fa;
            padding: 25px;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }

        .remediation-steps h4 {
            color: #667eea;
            margin-bottom: 15px;
            font-size: 1.2em;
        }

        .remediation-steps ol {
            margin-left: 20px;
        }

        .remediation-steps li {
            margin-bottom: 10px;
            line-height: 1.6;
        }

        .remediation-steps code {
            background: #e9ecef;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
        }

        .policy-template {
            background: #2d3748;
            color: #e2e8f0;
            padding: 20px;
            border-radius: 8px;
            margin: 15px 0;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            overflow-x: auto;
        }

        .required-settings {
            background: #fff9e6;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #ffc107;
            margin: 15px 0;
        }

        .required-settings h4 {
            color: #f59e0b;
            margin-bottom: 10px;
        }

        .required-settings ul {
            margin-left: 20px;
        }

        .required-settings li {
            margin-bottom: 8px;
        }

        .license-requirement {
            background: #e3f2fd;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #2196f3;
            margin: 15px 0;
        }

        .license-requirement strong {
            color: #1976d2;
        }

        .exceptions {
            background: #fce4ec;
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #e91e63;
            margin: 15px 0;
        }

        .exceptions h4 {
            color: #c2185b;
            margin-bottom: 10px;
        }

        .reference-links {
            margin-top: 20px;
            padding-top: 20px;
            border-top: 1px solid #e0e0e0;
        }

        .reference-links a {
            color: #667eea;
            text-decoration: none;
            display: inline-block;
            margin-right: 15px;
            margin-bottom: 10px;
            padding: 8px 15px;
            background: #f0f4ff;
            border-radius: 5px;
            transition: all 0.3s ease;
        }

        .reference-links a:hover {
            background: #667eea;
            color: white;
        }

        .footer {
            background: #2d3748;
            color: white;
            padding: 30px;
            text-align: center;
        }

        .footer p {
            margin-bottom: 10px;
        }

        .toggle-icon {
            font-size: 1.5em;
            color: #667eea;
            transition: transform 0.3s ease;
        }

        .control-header.expanded .toggle-icon {
            transform: rotate(180deg);
        }

        @media print {
            body {
                background: white;
                padding: 0;
            }

            .control-details {
                display: block !important;
            }

            .control-header {
                cursor: default;
            }

            .pagination-controls {
                display: none;
            }
        }

        .critical-banner {
            background: linear-gradient(135deg, #dc3545 0%, #c82333 100%);
            color: white;
            padding: 20px;
            margin: 20px 0;
            border-radius: 10px;
            text-align: center;
            font-size: 1.2em;
            font-weight: bold;
            box-shadow: 0 4px 6px rgba(220, 53, 69, 0.3);
        }

        /* Pagination Styles */
        .pagination-controls {
            position: sticky;
            top: 0;
            z-index: 1000;
            background: white;
            padding: 16px 24px;
            border-bottom: 2px solid #e2e8f0;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.1);
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 16px;
            flex-wrap: wrap;
        }

        .pagination-buttons {
            display: flex;
            gap: 8px;
            align-items: center;
        }

        .pagination-btn {
            background: #3182ce;
            color: white;
            border: none;
            padding: 10px 20px;
            border-radius: 4px;
            font-weight: 600;
            cursor: pointer;
            transition: background-color 0.2s ease;
            font-size: 0.9em;
        }

        .pagination-btn:hover:not(:disabled) {
            background: #2c5282;
        }

        .pagination-btn:disabled {
            background: #cbd5e0;
            color: #a0aec0;
            cursor: not-allowed;
        }

        .pagination-info {
            font-size: 0.95em;
            font-weight: 600;
            color: #2d3748;
            padding: 8px 16px;
            background: #f7fafc;
            border-radius: 4px;
            border: 1px solid #e2e8f0;
        }

        .view-mode-toggle {
            display: flex;
            gap: 0;
            border: 1px solid #e2e8f0;
            border-radius: 4px;
            overflow: hidden;
        }

        .view-mode-btn {
            padding: 8px 16px;
            border: none;
            background: white;
            color: #4a5568;
            cursor: pointer;
            font-weight: 600;
            font-size: 0.85em;
            transition: all 0.2s ease;
            border-right: 1px solid #e2e8f0;
        }

        .view-mode-btn:last-child {
            border-right: none;
        }

        .view-mode-btn.active {
            background: #3182ce;
            color: white;
        }

        .view-mode-btn:hover:not(.active) {
            background: #f7fafc;
        }

        .control-item {
            display: none;
        }

        .control-item.active {
            display: block;
        }

        .control-navigation-footer {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            background: rgba(255, 255, 255, 0.95);
            padding: 15px;
            border-top: 2px solid #667eea;
            box-shadow: 0 -4px 6px rgba(0, 0, 0, 0.1);
            display: flex;
            justify-content: center;
            gap: 20px;
            z-index: 1000;
        }

        .jump-to-control {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .jump-to-control select {
            padding: 8px 12px;
            border: 1px solid #e2e8f0;
            border-radius: 4px;
            font-size: 0.9em;
            cursor: pointer;
            background: white;
            color: #2d3748;
        }

        .progress-bar-container {
            width: 300px;
            height: 6px;
            background: #e2e8f0;
            border-radius: 3px;
            overflow: hidden;
        }

        .progress-bar {
            height: 100%;
            background: #3182ce;
            transition: width 0.3s ease;
        }

        /* Floating navigation for "View All" mode */
        .floating-nav {
            position: fixed;
            bottom: 24px;
            right: 24px;
            display: none;
            flex-direction: column;
            gap: 8px;
            z-index: 2000;
        }

        .floating-nav.visible {
            display: flex;
        }

        .floating-nav-btn {
            width: 56px;
            height: 56px;
            border-radius: 50%;
            background: #3182ce;
            color: white;
            border: none;
            font-size: 20px;
            cursor: pointer;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            transition: all 0.2s ease;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .floating-nav-btn:hover {
            background: #2c5282;
            box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
        }

        .floating-nav-btn.scroll-top {
            background: #38a169;
        }

        .floating-nav-btn.scroll-top:hover {
            background: #2f855a;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ ScubaGear Security Analysis Report</h1>
            <div class="subtitle">Scuba Team Compliance Assessment</div>
            <div class="tenant-info">
                <div class="tenant-info-item">
                    <div class="label">Tenant Display Name</div>
                    <div class="value">$($metadata.DisplayName)</div>
                </div>
                <div class="tenant-info-item">
                    <div class="label">Tenant Domain Name</div>
                    <div class="value">$($metadata.DomainName)</div>
                </div>
                <div class="tenant-info-item">
                    <div class="label">Tenant ID</div>
                    <div class="value">$($metadata.TenantId)</div>
                </div>
                <div class="tenant-info-item">
                    <div class="label">Report Date</div>
                    <div class="value">$reportDateFormatted $timezoneName</div>
                </div>
            </div>
        </div>

"@

    # Group controls by category - count them first for pagination
    $controlIndex = 0
    foreach ($group in $controls) {
        $groupName = $group.GroupName
        $groupNumber = $group.GroupNumber
        $groupUrl = $group.GroupReferenceURL

        # Filter to only show non-passing controls
        $issueControls = $group.Controls | Where-Object { $_.Result -ne "Pass" }

        if ($issueControls) {
            foreach ($control in $issueControls) {
                $controlIndex++
            }
        }
    }
    $totalControls = $controlIndex

    # Add pagination controls BEFORE summary page
    $html += @"
        <div class="pagination-controls" id="paginationTop">
            <div class="pagination-buttons">
                <button class="pagination-btn" id="prevBtn" onclick="navigateControl(-1)">◀ Previous</button>
                <div class="pagination-info">
                    <span id="currentControl">Summary</span> / <span id="totalControls">$totalControls</span>
                </div>
                <button class="pagination-btn" id="nextBtn" onclick="navigateControl(1)">Start Review ▶</button>
            </div>
            <div class="view-mode-toggle">
                <button class="view-mode-btn active" id="singleViewBtn" onclick="setViewMode('single')">One at a Time</button>
                <button class="view-mode-btn" id="allViewBtn" onclick="setViewMode('all')">View All</button>
            </div>
            <div class="jump-to-control">
                <label for="controlSelect" style="font-weight: bold;">Jump to:</label>
                <select id="controlSelect" onchange="jumpToControl(this.value)">
                </select>
            </div>
        </div>
        <div class="progress-bar-container" style="margin: 10px 40px;">
            <div class="progress-bar" id="progressBar" style="width: 0%;"></div>
        </div>

        <!-- Summary Page - Shown when user is on page 0 -->
        <div class="content control-item" id="summary-page" style="max-width: 100% !important; overflow: hidden !important; position: relative !important;">
            <div class="section" style="max-width: 100% !important; overflow: hidden !important;">
                <h2 class="section-title">📊 Assessment Dashboard</h2>

                <div class="dashboard">
                    <div class="metric-card pass">
                        <div class="label">Passed</div>
                        <div class="number">$($summary.Passes)</div>
                    </div>
                    <div class="metric-card fail">
                        <div class="label">Failed</div>
                        <div class="number">$($summary.Failures)</div>
                    </div>
                    <div class="metric-card error">
                        <div class="label">Errors</div>
                        <div class="number">$($summary.Errors)</div>
                    </div>
                    <div class="metric-card warning">
                        <div class="label">Warnings</div>
                        <div class="number">$($summary.Warnings)</div>
                    </div>
                    <div class="metric-card manual">
                        <div class="label">Manual Review</div>
                        <div class="number">$($summary.Manual)</div>
                    </div>
                </div>

"@

    if ($criticalIssues -gt 0) {
        $html += @"
                <div class="critical-banner">
                    ATTENTION: $criticalIssues Critical Issues Require Immediate Action
                </div>

"@
    }

    $html += @"
                <h2 class="section-title" style="margin-top: 40px;">Executive Summary</h2>
                <div class="info-box">
                    <p><strong>Tenant:</strong> $($metadata.DisplayName) ($($metadata.DomainName))</p>
                    <p><strong>Assessment Date:</strong> $(Get-Date $metadata.TimestampZulu -Format "MMMM dd, yyyy HH:mm UTC")</p>
                    <p><strong>Tool Version:</strong> ScubaGear $($metadata.ToolVersion)</p>
                    <p><strong>Products Assessed:</strong> $($metadata.ProductsAssessed -join ", ")</p>
                </div>

                <div class="info-box $(if ($criticalIssues -gt 0) { 'error' } else { 'success' })">
                    <h3>Assessment Results</h3>
                    <ul>
                        <li><strong>Total Policies Evaluated:</strong> $totalPolicies</li>
                        <li><strong>Critical Issues:</strong> $criticalIssues (Failures: $($summary.Failures), Errors: $($summary.Errors))</li>
                        <li><strong>Warnings:</strong> $($summary.Warnings) controls require attention</li>
                        <li><strong>Manual Review Required:</strong> $($summary.Manual) controls</li>
                    </ul>
                </div>

                <div class="info-box" style="background: #e8f4fd; border-left: 4px solid #2196f3; margin-top: 30px;">
                    <h3>🚀 Get Started</h3>
                    <p>Click <strong>"Start Review ▶"</strong> or use the dropdown menu above to begin reviewing individual baseline controls.</p>
                    <p>Use <strong>keyboard shortcuts</strong>: Arrow keys (← →) to navigate between controls.</p>
                </div>

                <h2 class="section-title" style="margin-top: 40px;">📝 Action Items Summary</h2>
                <div class="info-box">
                    <h3>Recommended Prioritization:</h3>
                    <ol>
                        <li><strong>CRITICAL (Immediate):</strong> Address all "Shall" policies with "Error" or "Fail" status</li>
                        <li><strong>HIGH (Within 30 days):</strong> Configure missing Conditional Access policies</li>
                        <li><strong>MEDIUM (Within 60 days):</strong> Implement PIM and privileged access controls</li>
                        <li><strong>LOW (Within 90 days):</strong> Address "Should" policies and optimize configurations</li>
                    </ol>
                </div>

                <div class="info-box warning">
                    <h3>⚠️ Important Notes:</h3>
                    <ul>
                        <li>Always test Conditional Access policies in Report-only mode before enforcement</li>
                        <li>Ensure emergency access (break-glass) accounts are properly configured and excluded where appropriate</li>
                        <li>Document all policy changes and exemptions</li>
                        <li>Review and update exemptions quarterly</li>
                        <li>Coordinate with application owners before blocking legacy authentication</li>
                    </ul>
                </div>
            </div>
        </div>

"@

    # Reset counter and generate HTML for individual controls
    $controlIndex = 0

    # Group controls by category
    foreach ($group in $controls) {
        $groupName = $group.GroupName
        $groupNumber = $group.GroupNumber
        $groupUrl = $group.GroupReferenceURL

        # Filter to only show non-passing controls
        $issueControls = $group.Controls | Where-Object { $_.Result -ne "Pass" }

        if ($issueControls) {
            foreach ($control in $issueControls) {
                $controlIndex++
                $controlId = $control.'Control ID'
                $requirement = $control.Requirement
                $result = $control.Result
                $details = $control.Details
                $criticality = $control.Criticality

                # Get baseline policy information from schema instead of hardcoded hashtable
                $policyInfo = $null
                if ($ConfigSchema) {
                    $policyInfo = Get-ValidationSchema -ControlId $controlId -ConfigSchema $ConfigSchema
                }
                $analysis = Get-FailureRootCause -Control $control -PolicyInfo $policyInfo -Results $results -ConfigSchema $ConfigSchema

                $resultClass = $result.ToLower()

                $html += @"
        <div class="content control-item $(if ($controlIndex -eq 1) { 'active' } else { '' })" id="control-$controlIndex" data-control-id="$controlId" style="max-width: 100% !important; overflow: hidden !important; position: relative !important;">
            <div class="section" style="max-width: 100% !important; overflow: hidden !important;">
                <h2 class="section-title">$groupNumber. $groupName - $controlId</h2>
"@

                $html += @"
                <div class="control-card $resultClass">
                    <div class="control-header" onclick="toggleDetails('$controlId')">
                        <div class="control-title">
                            <div class="control-id">$controlId</div>
                            <div class="control-requirement">$requirement</div>
                        </div>
                        <div>
                            <span class="status-badge $resultClass">$result</span>
                            <span class="toggle-icon">▼</span>
                        </div>
                    </div>
                    <div class="control-details expanded" id="details-$controlId">
"@

                # Root Cause Analysis
                $html += @"
                        <div class="detail-section">
                            <h3>🔍 Root Cause Analysis</h3>
                            <div class="info-box $(if ($result -eq 'Error' -or $result -eq 'Fail') { 'error' } else { 'warning' })">
                                <p><strong>Issue Type:</strong> $($analysis.RootCause)</p>
                                <p><strong>ScubaGear Details:</strong> $details</p>
                                <p><strong>Criticality:</strong> $criticality</p>
                            </div>
                        </div>
"@

                # Add policy details if found - as a SEPARATE section
                if ($analysis.AllPolicies -and $analysis.AllPolicies.Count -gt 0) {
                    # Sort policies by number of issues (least to most)
                    # Wrap in @() to ensure array type even when there is only one element
                    # (without @(), a single-element pipeline returns an unwrapped hashtable and [0] does a key lookup)
                    $sortedPolicies = @($analysis.AllPolicies | Sort-Object { $_.Issues.Count })
                    $bestPolicy = $sortedPolicies[0]  # Policy with fewest issues

                    $html += @"
                        <div class="detail-section">
                            <h3>🔎 Matching Conditional Access Policies Found ($($analysis.TotalPoliciesFound) total)</h3>
                            <p style="font-size: 0.85em; color: #718096; margin-bottom: 16px;">Policies sorted by compliance - best match first</p>
"@
                    $policyNum = 0
                    foreach ($policyData in $sortedPolicies) {
                        $policyNum++
                        $isBestPolicy = ($policyData.DisplayName -eq $bestPolicy.DisplayName -and $policyData.Id -eq $bestPolicy.Id)
                        $issueCount = if ($policyData.Issues) { $policyData.Issues.Count } else { 0 }

                        # Determine card class
                        $cardClass = if ($policyData.MeetsCriteria) {
                            'passing'
                        } elseif ($isBestPolicy) {
                            'best-match'
                        } else {
                            'has-issues'
                        }

                        $policyStatusText = if ($policyData.MeetsCriteria) {
                            '✅ PASSES ALL CHECKS'
                        } elseif ($isBestPolicy) {
                            "⭐ BEST MATCH ($issueCount issue" + $(if ($issueCount -ne 1) { 's' } else { '' }) + ")"
                        } else {
                            "❌  $issueCount ISSUE" + $(if ($issueCount -ne 1) { 'S' } else { '' })
                        }

                        # Best match badge
                        $bestMatchBadge = if ($isBestPolicy -and $issueCount -gt 0) {
                            "<div class='best-match-badge'>⭐ Best Match - Start Here</div>"
                        } else { "" }

                        $html += @"
                                <div class="policy-card $cardClass">
                                    $bestMatchBadge
                                    <div class="policy-header">
                                        <strong style="font-size: 1em; color: #2d3748;">Policy #$policyNum</strong>
                                        <span style="margin-left: 12px; font-size: 0.9em; font-weight: 600;">$policyStatusText</span>
                                    </div>
                                    <ul class="policy-details-list">
                                        <li><strong>Name:</strong> $($policyData.DisplayName)</li>
                                        <li><strong>ID:</strong> <code style="font-size: 0.85em; background: #edf2f7; padding: 2px 6px; border-radius: 3px;">$($policyData.Id)</code></li>
                                        <li><strong>State:</strong> <span style="color: $(if ($policyData.State -eq 'enabled') { '#38a169' } else { '#d69e2e' }); font-weight: 600;">$($policyData.State)</span></li>
"@

                        if ($policyData.IncludedRoles) {
                            $html += @"
                                        <li><strong>Roles Covered:</strong> $($policyData.IncludedRoles) roles</li>
"@
                        }

                        $html += @"
                                    </ul>
"@

                        # Show policy-specific issues if any
                        if ($policyData.Issues -and $policyData.Issues.Count -gt 0) {
                            $html += @"
                                    <div class="policy-issues">
                                        <strong style="color: #975a16; font-size: 0.9em;">⚠️ Issues with this policy:</strong>
                                        <ul class="policy-issues-list">
"@
                            foreach ($issue in $policyData.Issues) {
                                # Parse structured issue format
                                $parts = $issue -split '\|'
                                $mainIssue = $parts[0]
                                $details = $null
                                $suggestion = $null

                                foreach ($part in $parts[1..($parts.Length-1)]) {
                                    if ($part -match '^DETAILS:(.+)') {
                                        $details = $matches[1]
                                    } elseif ($part -match '^SUGGESTION:(.+)') {
                                        $suggestion = $matches[1]
                                    }
                                }

                                $mainIssueHtml = [System.Web.HttpUtility]::HtmlEncode($mainIssue) -replace "`n", "<br>"
                                $html += "                                            <li><strong>$mainIssueHtml</strong>"

                                # Add details as indented sub-item
                                if ($details) {
                                    $detailsHtml = [System.Web.HttpUtility]::HtmlEncode($details) -replace "`n", "<br>"
                                    $html += "<div class='issue-details'>$detailsHtml</div>"
                                }

                                # Add suggestion
                                if ($suggestion) {
                                    $suggestionHtml = [System.Web.HttpUtility]::HtmlEncode($suggestion) -replace "`n", "<br>"
                                    $html += "<div class='issue-suggestion'><strong style='color: #2c5282;'>💡 Suggestion:</strong> $suggestionHtml</div>"
                                }

                                $html += "</li>`n"
                            }
                            $html += @"
                                        </ul>
                                    </div>
"@
                        }

                        $html += @"
                                </div>
"@
                    }

                    # Close the policy section
                    $html += @"
                        </div>
"@
                } elseif ($analysis.PolicyDetails) {
                    # Fallback to old single-policy display for backward compatibility
                    $html += @"
                                <hr style="margin: 15px 0; border: none; border-top: 1px solid #ccc;">
                                <p><strong>🔎 Actual Policy Found in Tenant:</strong></p>
                                <ul style="margin-left: 20px;">
                                    <li><strong>Display Name:</strong> $($analysis.PolicyDetails.DisplayName)</li>
                                    <li><strong>Policy ID:</strong> <code>$($analysis.PolicyDetails.Id)</code></li>
                                    <li><strong>State:</strong> <span style="color: $(if ($analysis.PolicyDetails.State -eq 'enabled') { 'green' } else { 'orange' });">$($analysis.PolicyDetails.State)</span></li>
"@

                    if ($analysis.PolicyDetails.IncludedRoles) {
                        $html += @"
                                    <li><strong>Roles Covered:</strong> $($analysis.PolicyDetails.IncludedRoles) roles</li>
"@
                    }

                    $html += @"
                                </ul>
"@
                }

                # Close control-details div FIRST
                $html += @"
                    </div>
"@

                # Action Items - NOW OUTSIDE collapsible section, BELOW the card
                if ($analysis.Recommendations.Count -gt 0) {
                    $html += @"
                    <div class="detail-section" style="margin: 20px 24px;">
                        <h3>Action Items</h3>
                        <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 20px; border-radius: 8px; color: white;">
                            <ol style="margin-left: 20px; line-height: 2; font-size: 1.05em;">
"@
                    foreach ($rec in $analysis.Recommendations) {
                        $html += "                                <li>$rec</li>`n"
                    }
                    $html += @"
                            </ol>
                        </div>
                    </div>
"@
                }

                # Add link to exclusions documentation
                if ($analysis.MissingSettings -match "excluded") {
                    $html += @"
                    <div class="detail-section" style="margin: 20px 24px;">
                        <div style="padding: 15px; background: #e3f2fd; border-radius: 5px; border-left: 4px solid #2196f3;">
                            <p style="margin-bottom: 10px;"><strong>📚 Need Help with Exclusions?</strong></p>
                            <p>Learn how to properly document and manage Conditional Access policy exclusions in the ScubaGear configuration:</p>
                            <p style="margin-top: 10px;">
                                <a href="https://github.com/cisagov/ScubaGear/blob/main/docs/configuration/configuration.md" target="_blank" style="color: #1976d2; font-weight: bold; text-decoration: none;">
                                    📖 View ScubaGear Configuration Documentation →
                                </a>
                            </p>
                        </div>
                    </div>
"@
                }

                # Policy Remediation & Configuration - NOW OUTSIDE collapsible, BELOW Action Items
                if ($policyInfo) {
                    $html += @"
                    <div class="detail-section" style="margin: 20px 24px;">
                        <h3>📋 Remediation Steps & Configuration</h3>
"@
                    # Determine whether to show the step-by-step policy creation instructions.
                    # Hide them when a matching policy already exists AND its only issues are
                    # excluded users/groups (i.e., the fix is to add CapExclusions in ScubaConfig,
                    # not to create a new policy from scratch).
                    $showStepByStep = $true
                    if ($analysis.AllPolicies -and $analysis.AllPolicies.Count -gt 0) {
                        $bestForCheck = @($analysis.AllPolicies | Sort-Object { $_.Issues.Count })[0]
                        if ($bestForCheck) {
                            $exclusionIssues    = @($bestForCheck.Issues | Where-Object { $_ -match 'excluded user|excluded group' })
                            $nonExclusionIssues = @($bestForCheck.Issues | Where-Object { $_ -notmatch 'excluded user|excluded group' })
                            if ($exclusionIssues.Count -gt 0 -and $nonExclusionIssues.Count -eq 0) {
                                $showStepByStep = $false
                            }
                        }
                    }

                    # Remediation Steps
                    if ($showStepByStep -and $policyInfo.remediationSteps -and $policyInfo.remediationSteps.Count -gt 0) {
                        $html += @"
                        <div style="margin-top: 10px;">
                            <h4>🔧 Step-by-Step Instructions</h4>
                            <div class="remediation-steps">
                                <ol>
"@
                        foreach ($step in $policyInfo.remediationSteps) {
                            # Format steps with proper HTML escaping
                            $formattedStep = [System.Web.HttpUtility]::HtmlEncode($step)
                            $formattedStep = $formattedStep -replace "  ", "&nbsp;&nbsp;"
                            $html += "                                    <li>$formattedStep</li>`n"
                        }
                        $html += @"
                                </ol>
                            </div>
                        </div>
"@
                    }

                    # YAML Configuration Example - Build dynamically from actual exclusions
                    # Only show if exclusionField is not "none"
                    $showYamlConfig = $true
                    if ($policyInfo -and $policyInfo.exclusionField -eq "none") {
                        $showYamlConfig = $false
                    }

                    if ($showYamlConfig) {
                        # Only use exclusions from the best match policy (policy with fewest issues)
                        $bestMatchIssues = @()
                        if ($analysis.AllPolicies) {
                            # Wrap in @() to ensure array type even when there is only one element
                            # (without @(), a single-element pipeline returns an unwrapped hashtable and [0] does a key lookup)
                            $sortedPolicies = @($analysis.AllPolicies | Sort-Object { if ($_.Issues) { $_.Issues.Count } else { 0 } })
                            $bestPolicy = $sortedPolicies[0]
                            if ($bestPolicy -and $bestPolicy.Issues) {
                                $bestMatchIssues = $bestPolicy.Issues
                            }
                        }

                        $exclusions = Get-ExclusionsFromIssues -Issues $bestMatchIssues
                        $rawDescription = if ($policyInfo -and $policyInfo.description) { $policyInfo.description } else { $requirement }
                        # Strip any trailing HTML (e.g. <div class='policy-indicators'>...) that may be embedded in the requirement string
                        $description = ($rawDescription -split '<div')[0].Trim()
                        $yamlBlock = Build-YamlExclusionsBlock -ControlId $controlId -Description $description -ExcludedUsers $exclusions.Users -ExcludedGroups $exclusions.Groups

                        # Determine note text based on whether exclusions were found
                        $noteText = if ($exclusions.Users.Count -gt 0 -or $exclusions.Groups.Count -gt 0) {
                            "<strong>Note:</strong> These are the actual exclusions found in your best-match policy. Review if they are justified (e.g., break-glass accounts). Add to your ScubaConfig.yaml to suppress these findings."
                        } else {
                            "<strong>Note:</strong> No exclusions detected in policies. This shows the YAML structure if you need to configure exclusions for this control."
                        }

                        $html += @"
                        <div style="margin-top: 20px;">
                            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                                <h4 style="margin: 0;">📄 ScubaConfig YAML Example</h4>
                                <button onclick="copyYamlToClipboard('yaml-$controlId')" style="background: #4299e1; color: white; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-size: 0.875em; display: flex; align-items: center; gap: 6px; transition: background 0.2s;" onmouseover="this.style.background='#3182ce'" onmouseout="this.style.background='#4299e1'">
                                    <span>📋</span>
                                    <span>Copy YAML</span>
                                </button>
                            </div>
                            <p style="margin-bottom: 10px; color: #4a5568;">Copy and paste this into your ScubaConfig.yaml file to configure exclusions:</p>
                            <div style="background: #2d3748; color: #e2e8f0; padding: 20px; border-radius: 8px; font-family: 'Courier New', monospace; font-size: 0.9em; overflow-x: auto; position: relative;">
                                <pre id="yaml-$controlId" style="margin: 0; color: #e2e8f0;"><code>$yamlBlock</code></pre>
                            </div>
                            <p style="margin-top: 10px; font-size: 0.9em; color: #718096;">
                                $noteText
                            </p>
                        </div>
"@
                    }

                    # Required Settings
                    if ($policyInfo.requiredSettings) {
                        $settingKeys = $policyInfo.requiredSettings.PSObject.Properties.Name
                        if ($settingKeys.Count -gt 0) {
                            $html += @"
                        <div style="margin-top: 20px;">
                            <h4>⚙️ Required Policy Settings</h4>
                            <div class="required-settings">
                                <h5>Configuration Requirements:</h5>
                                <ul>
"@
                            foreach ($key in $settingKeys) {
                                $value = $policyInfo.requiredSettings.$key
                                if ($value -is [array]) {
                                    $valueStr = ($value | ForEach-Object { "`"$_`"" }) -join ", "
                                } else {
                                    $valueStr = "`"$value`""
                                }
                                $html += "                                    <li><code>$key</code>: $valueStr</li>`n"
                            }
                            $html += @"
                                </ul>
                            </div>
                        </div>
"@
                        }
                    }

                    # Reference Links - Build control-specific anchor
                    $controlAnchor = $controlId.ToLower() -replace '\.', ''
                    $baselineUrl = "https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/baselines/aad.md#$controlAnchor"

                    $html += @"
                        <div style="margin-top: 20px; padding: 15px; background: #e9ecef; border-radius: 5px;">
                            <strong>📚 Reference Documentation:</strong><br>
                            <a href="$baselineUrl" target="_blank" style="margin: 5px 10px 5px 0; display: inline-block;">Baseline Policy ($controlId)</a>
                            <a href="$groupUrl" target="_blank" style="margin: 5px 10px 5px 0; display: inline-block;">Full AAD Baseline</a>
                            <a href="https://learn.microsoft.com/en-us/entra/identity/conditional-access/" target="_blank" style="margin: 5px 10px 5px 0; display: inline-block;">Conditional Access</a>
                            <a href="https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/" target="_blank" style="margin: 5px 10px 5px 0; display: inline-block;">PIM</a>
                        </div>
                    </div>
"@
                }

                # Close control-card, section, and control-item divs
                $html += @"
                </div>
            </div>
        </div>
"@
            }
        }
    }

    # Add floating navigation and footer
    $html += @"
        <!-- Floating Navigation for "View All" mode -->
        <div class="floating-nav" id="floatingNav">
            <button class="floating-nav-btn scroll-top" onclick="scrollToTop()" title="Scroll to Top">
                ⬆
            </button>
            <button class="floating-nav-btn" onclick="scrollToPreviousSection()" title="Previous Section">
                ▲
            </button>
            <button class="floating-nav-btn" onclick="scrollToNextSection()" title="Next Section">
                ▼
            </button>
        </div>

        <div class="footer">
            <p><strong>ScubaGear Deep Dive Analysis Report</strong></p>
            <p>Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
            <p>ScubaGear Version: $($metadata.ToolVersion)</p>
            <p style="font-size: 0.85em; opacity: 0.7;">Report UUID: $($metadata.ReportUUID)</p>
        </div>
    </div>

    <script>
        let currentControlIndex = 1;
        let totalControlsCount = $totalControls;
        let viewMode = 'single'; // 'single' or 'all'
        let currentSectionIndex = 0;

        function copyYamlToClipboard(elementId) {
            const yamlElement = document.getElementById(elementId);
            const yamlText = yamlElement.textContent;
            const button = event.target.closest('button');
            const originalHTML = button.innerHTML;

            // Try modern Clipboard API first
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(yamlText).then(function() {
                    // Show success feedback
                    button.innerHTML = '<span>✅</span><span>Copied!</span>';
                    button.style.background = '#48bb78';

                    setTimeout(function() {
                        button.innerHTML = originalHTML;
                        button.style.background = '#4299e1';
                    }, 2000);
                }).catch(function(err) {
                    console.error('Clipboard API failed: ', err);
                    // Fall back to execCommand
                    fallbackCopy(yamlText, button, originalHTML);
                });
            } else {
                // Use fallback for file:// protocol and older browsers
                fallbackCopy(yamlText, button, originalHTML);
            }
        }

        function fallbackCopy(text, button, originalHTML) {
            // Create a temporary textarea element
            const textArea = document.createElement('textarea');
            textArea.value = text;

            // Make it visible but off-screen
            textArea.style.position = 'fixed';
            textArea.style.top = '0';
            textArea.style.left = '0';
            textArea.style.width = '2em';
            textArea.style.height = '2em';
            textArea.style.padding = '0';
            textArea.style.border = 'none';
            textArea.style.outline = 'none';
            textArea.style.boxShadow = 'none';
            textArea.style.background = 'transparent';

            document.body.appendChild(textArea);
            textArea.focus();
            textArea.select();

            try {
                const successful = document.execCommand('copy');
                if (successful) {
                    button.innerHTML = '<span>✅</span><span>Copied!</span>';
                    button.style.background = '#48bb78';

                    setTimeout(function() {
                        button.innerHTML = originalHTML;
                        button.style.background = '#4299e1';
                    }, 2000);
                } else {
                    throw new Error('execCommand returned false');
                }
            } catch (err) {
                console.error('Fallback copy failed: ', err);
                alert('Failed to copy to clipboard. Please select and copy manually (Ctrl+C).');
            }

            document.body.removeChild(textArea);
        }

        function toggleDetails(controlId) {
            const details = document.getElementById('details-' + controlId);
            const header = details.previousElementSibling;

            if (details.classList.contains('expanded')) {
                details.classList.remove('expanded');
                header.classList.remove('expanded');
            } else {
                details.classList.add('expanded');
                header.classList.add('expanded');
            }
        }

        function scrollToTop() {
            window.scrollTo({ top: 0, behavior: 'smooth' });
            currentSectionIndex = 0;
        }

        function scrollToNextSection() {
            const sections = document.querySelectorAll('.control-item.active');
            currentSectionIndex++;
            if (currentSectionIndex >= sections.length) {
                currentSectionIndex = sections.length - 1;
            }
            if (sections[currentSectionIndex]) {
                sections[currentSectionIndex].scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        }

        function scrollToPreviousSection() {
            const sections = document.querySelectorAll('.control-item.active');
            currentSectionIndex--;
            if (currentSectionIndex < 0) {
                currentSectionIndex = 0;
            }
            if (sections[currentSectionIndex]) {
                sections[currentSectionIndex].scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        }

        function navigateControl(direction) {
            const newIndex = currentControlIndex + direction;

            // Allow navigation to summary (0) and all controls (1 to totalControlsCount)
            if (newIndex >= 0 && newIndex <= totalControlsCount) {
                showControl(newIndex);
            }
        }

        function showControl(index) {
            // Hide all controls
            document.querySelectorAll('.control-item').forEach(item => {
                item.classList.remove('active');
            });

            // Handle summary page (index 0)
            if (index === 0) {
                document.getElementById('summary-page').classList.add('active');
                currentControlIndex = 0;

                // Update UI
                document.getElementById('currentControl').textContent = 'Summary';
                document.getElementById('controlSelect').value = 0;

                // Update progress bar to 0
                document.getElementById('progressBar').style.width = '0%';

                // Update button states
                document.getElementById('prevBtn').disabled = true;
                document.getElementById('nextBtn').disabled = false;
                document.getElementById('nextBtn').textContent = 'Start Review ▶';

                return;
            }

            // Hide summary page if showing a control
            document.getElementById('summary-page').classList.remove('active');
            document.getElementById('nextBtn').textContent = 'Next ▶';

            // Show selected control
            const controlElement = document.getElementById('control-' + index);
            if (controlElement) {
                controlElement.classList.add('active');
                currentControlIndex = index;

                // Update UI
                document.getElementById('currentControl').textContent = index;
                document.getElementById('controlSelect').value = index;

                // Update progress bar
                const progress = (index / totalControlsCount) * 100;
                document.getElementById('progressBar').style.width = progress + '%';

                // Update button states
                document.getElementById('prevBtn').disabled = false;
                document.getElementById('prevBtn').textContent = (index === 1) ? '◀ Back to Summary' : '◀ Previous';
                document.getElementById('nextBtn').disabled = (index === totalControlsCount);

                // Scroll to top when navigating to a new control
                // Use setTimeout to ensure DOM has updated before scrolling
                setTimeout(() => {
                    window.scrollTo({ top: 0, behavior: 'instant' });
                }, 0);
            }
        }

        function jumpToControl(index) {
            showControl(parseInt(index));
        }

        function setViewMode(mode) {
            viewMode = mode;

            // Update button states
            document.getElementById('singleViewBtn').classList.toggle('active', mode === 'single');
            document.getElementById('allViewBtn').classList.toggle('active', mode === 'all');

            if (mode === 'all') {
                // Show all controls AND summary page
                document.getElementById('summary-page').classList.add('active');
                document.querySelectorAll('.control-item').forEach(item => {
                    item.classList.add('active');
                });
                // Hide pagination controls
                document.getElementById('paginationTop').style.display = 'none';
                // Show floating navigation
                document.getElementById('floatingNav').classList.add('visible');
                // Reset section index
                currentSectionIndex = 0;
            } else {
                // Hide all first
                document.querySelectorAll('.control-item').forEach(item => {
                    item.classList.remove('active');
                });
                // Show only current control
                showControl(currentControlIndex);
                // Show pagination controls
                document.getElementById('paginationTop').style.display = 'flex';
                // Hide floating navigation
                document.getElementById('floatingNav').classList.remove('visible');
            }
        }

        // Initialize on page load
        document.addEventListener('DOMContentLoaded', function() {
            // Populate dropdown with Summary option
            const select = document.getElementById('controlSelect');

            // Add Summary option
            const summaryOption = document.createElement('option');
            summaryOption.value = 0;
            summaryOption.textContent = '📊 Summary Dashboard';
            select.appendChild(summaryOption);

            // Add all control options
            for (let i = 1; i <= totalControlsCount; i++) {
                const controlItem = document.getElementById('control-' + i);
                const controlId = controlItem.getAttribute('data-control-id');
                const option = document.createElement('option');
                option.value = i;
                option.textContent = i + '. ' + controlId;
                select.appendChild(option);
            }

            // Show summary page first
            showControl(0);

            // Add keyboard navigation
            document.addEventListener('keydown', function(e) {
                if (viewMode === 'single') {
                    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                        e.preventDefault();
                        navigateControl(1);
                    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                        e.preventDefault();
                        navigateControl(-1);
                    }
                }
            });
        });
    </script>
</body>
</html>
"@

    return $html
}

# Main execution
try {
    Write-Host "Starting ScubaGear Results Analysis..." -ForegroundColor Cyan
    Write-Host ""

    # Initialize script-level variables for schema paths
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $script:BaselineSchemaPath = Join-Path $scriptDir "ScubaGearResultsBaselineSchema.json"
    $script:ConfigSchemaPath = Join-Path $scriptDir "ScubaGearResultsConfigSchema.json"
    $script:FriendlyNamesCache = $null

    # Validate input file
    if (-not (Test-Path $ResultsPath)) {
        throw "Results file not found: $ResultsPath"
    }

    Write-Host "Reading results from: $ResultsPath" -ForegroundColor Yellow
    $results = Get-Content $ResultsPath -Raw | ConvertFrom-Json

    # Set OutputPath to same directory as ResultsPath if not specified
    if ([string]::IsNullOrWhiteSpace($OutputPath)) {
        $resultsDir = Split-Path -Path $ResultsPath -Parent
        $OutputPath = Join-Path -Path $resultsDir -ChildPath "ScubaGearResultsAnalysisReport.html"
    }
    elseif (-not [System.IO.Path]::IsPathRooted($OutputPath) -and -not $OutputPath.Contains([System.IO.Path]::DirectorySeparatorChar)) {
        # If OutputPath is just a filename (no path), put it in the same directory as ResultsPath
        $resultsDir = Split-Path -Path $ResultsPath -Parent
        $OutputPath = Join-Path -Path $resultsDir -ChildPath $OutputPath
    }

    Write-Host "Successfully loaded results" -ForegroundColor Green
    Write-Host "   Tenant: $($results.MetaData.DisplayName)" -ForegroundColor Gray
    Write-Host "   Scan Date: $($results.MetaData.TimestampZulu)" -ForegroundColor Gray
    Write-Host ""

    # Load baseline schema
    $configSchema = $null
    if (Test-Path $script:BaselineSchemaPath) {
        Write-Host "Loading baseline schema from: $script:BaselineSchemaPath" -ForegroundColor Yellow
        $configSchema = Get-Content $script:BaselineSchemaPath -Raw | ConvertFrom-Json
        Write-Host "Baseline schema loaded" -ForegroundColor Green
        Write-Host ""
    }

    # Load config schema (for YAML structure)
    $configDefinitions = $null
    if ($ConfigSchemaPath -and (Test-Path $ConfigSchemaPath)) {
        Write-Host "Loading config schema from: $ConfigSchemaPath" -ForegroundColor Yellow
        $configDefinitions = Get-Content $ConfigSchemaPath -Raw | ConvertFrom-Json
        Write-Host "Config schema loaded" -ForegroundColor Green
        Write-Host ""
    }

    # Generate report
    Write-Host "Generating analysis report..." -ForegroundColor Cyan
    Add-Type -AssemblyName System.Web
    $htmlReport = ConvertTo-HtmlReport -Results $results -ConfigSchema $configSchema

    # Save report
    $htmlReport | Out-File -FilePath $OutputPath -Encoding UTF8

    Write-Host "Report generated successfully!" -ForegroundColor Green
    Write-Host ""
    Write-Host "Report saved to: $OutputPath" -ForegroundColor Cyan
    Write-Host ""

    # Display summary statistics
    $summary = $results.Summary.AAD
    $totalPolicies = $summary.Manual + $summary.Failures + $summary.Warnings + $summary.Errors + $summary.Passes

    Write-Host "Quick Summary:" -ForegroundColor Cyan
    Write-Host "   Passed:          $($summary.Passes)" -ForegroundColor Green
    Write-Host "   Failed:          $($summary.Failures)" -ForegroundColor Red
    Write-Host "   Errors:          $($summary.Errors)" -ForegroundColor DarkYellow
    Write-Host "   Warnings:        $($summary.Warnings)" -ForegroundColor Yellow
    Write-Host "   Manual Review:   $($summary.Manual)" -ForegroundColor Gray
    Write-Host ""

    # Open report in default browser
    Write-Host "Opening report in default browser..." -ForegroundColor Cyan
    Start-Process $OutputPath

    Write-Host "Analysis complete!" -ForegroundColor Green
}
catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    exit 1
}
