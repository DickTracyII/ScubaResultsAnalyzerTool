# ScubaGear Deep Dive Analysis Report

A PowerShell tool that analyzes ScubaGear assessment results and generates comprehensive, interactive HTML reports with detailed remediation guidance and actionable YAML configuration examples.

## Overview

The ScubaGear Deep Dive Analysis Report transforms raw ScubaGear JSON output into an actionable remediation roadmap. It provides:

- **Visual Compliance Dashboard** - At-a-glance view of your security posture
- **Root Cause Analysis** - Intelligent identification of policy misconfigurations
- **Step-by-Step Remediation** - Detailed instructions from baseline schemas
- **Best-Match Policy Detection** - Identifies policies closest to compliance
- **Dynamic YAML Generation** - Auto-generates configuration with actual exclusions found
- **Copy-to-Clipboard** - One-click YAML copying for easy implementation

## Prerequisites

- **PowerShell 5.1** or higher
- **ScubaGear Results** - JSON output from a ScubaGear assessment
- **Schema Files** (must be in the same directory as the script):
  - `ScubaGearResultsBaselineSchema.json` - Baseline validation rules and remediation steps
  - `ScubaGearResultsConfigSchema.json` - Configuration structure for friendly names and exclusions

## Quick Start

### Step 1: Run ScubaGear Assessment

First, run a ScubaGear assessment to generate the results JSON file:

```powershell
# Import the ScubaGear module
Import-Module ScubaGear

# Run assessment against Azure Active Directory (Entra ID)
Invoke-Scuba -ProductNames aad -OutPath ".\M365BaselineConformance"
```

This will create a timestamped folder (e.g., `M365BaselineConformance_2026_03_19_16_23_07`) containing:
- `ScubaResults_[uuid].json` - The results file you'll analyze
- Other ScubaGear output files

**Example Invoke-Scuba Options:**
```powershell
# Assess multiple products
Invoke-Scuba -ProductNames aad,teams,exo -OutPath ".\Results"

# Assess all Microsoft 365 products
Invoke-Scuba -ProductNames * -OutPath ".\Results"
```

For more ScubaGear options, see the [ScubaGear documentation](https://github.com/cisagov/ScubaGear).

### Step 2: Analyze Results

Once you have the ScubaGear results JSON, run the analyzer:

#### Basic Usage

```powershell
.\AnalyzeScubaGearResults.scubalike.ps1 -ResultsPath ".\M365BaselineConformance_2026_03_19_16_23_07\ScubaResults_852beaa0-7a35-4b51.json"
```

#### Custom Output Location

```powershell
.\AnalyzeScubaGearResults.scubalike.ps1 `
    -ResultsPath ".\M365BaselineConformance_2026_03_19_16_23_07\ScubaResults_852beaa0-7a35-4b51.json" `
    -OutputPath ".\Reports\MyAssessment-Report.html"
```

#### Choose Your Report Style

Two report styles are available:

**ScubaGear Style** (flat, institutional design matching official reports):
```powershell
.\AnalyzeScubaGearResults.scubalike.ps1 -ResultsPath ".\path\to\ScubaResults.json"
```

**Modern Style** (gradient design with modern UI):
```powershell
.\AnalyzeScubaGearResults.modernlook.ps1 -ResultsPath ".\path\to\ScubaResults.json"
```

**Note**: The schema files (`ScubaGearResultsBaselineSchema.json` and `ScubaGearResultsConfigSchema.json`) must be in the same directory as the script.

## How It Works

### 1. **Data Collection**
The tool reads three input sources:
- **ScubaGear Results JSON** - Contains actual policy configurations and test results
- **Baseline Schema** (`ScubaGearResultsBaselineSchema.json`) - Defines compliance requirements and remediation steps
- **Config Schema** (`ScubaGearResultsConfigSchema.json`) - Defines friendly names and valid configuration structure for exclusions

### 2. **Intelligent Analysis**

#### Root Cause Detection
- Identifies missing policies
- Detects misconfigured settings
- Finds policy exclusions (users/groups)
- Compares actual vs. required configurations

#### Best-Match Algorithm
For each failing control, the tool:
1. Identifies all policies that could satisfy the requirement
2. Sorts policies by number of issues (fewest first)
3. Highlights the "best match" - the policy closest to compliance
4. Recommends whether to fix existing policy or create new one

### 3. **Dynamic YAML Generation**

The tool automatically generates ready-to-use YAML configuration:

**What it does:**
- Extracts actual user and group exclusions from your best-match policy
- Only includes sections with actual data (Users/Groups)
- Uses real GUIDs from your environment
- Generates proper YAML syntax with correct indentation

**Example Output:**
```yaml
Aad:
  # Legacy authentication SHALL be blocked
  MS.AAD.1.1v1:
    CapExclusions:
      Groups:
        - 0000003-000e-0cc0-0bdd-0000000b007
```

**Smart Filtering:**
- Controls with `exclusionField: "none"` don't show YAML blocks
- Empty sections aren't included (no Users if no users excluded)
- Shows helpful comment when no exclusions detected

### 4. **HTML Report Generation**

The tool creates a rich, interactive HTML report with:

#### Summary Dashboard
- Pass/Fail/Warning/Error breakdown
- Quick statistics overview

#### Per-Control Details
- **Control Header**: ID, requirement, status badge
- **Root Cause Analysis**: What's wrong and why
- **Matching Policies**: All policies that could satisfy the requirement
  - Best match highlighted
  - Issue count for each policy
  - Configuration details with expand/collapse
- **Action Items**: Prioritized remediation recommendations
- **Remediation Steps**: Numbered instructions from baseline schema
- **YAML Configuration**: Copy-ready exclusion configuration
- **Required Settings**: Expected vs. actual configuration comparison

#### Interactive Features
- Single-view or All-controls view modes
- Collapsible sections
- Keyboard navigation (arrow keys)
- Floating navigation buttons
- Copy-to-clipboard for YAML blocks
- Jump-to-control dropdown

## 🔧 Schema Files Explained

### ScubaGearResultsBaselineSchema.json

Contains baseline definitions for each control:

```json
{
  "id": "MS.AAD.1.1v1",
  "name": "Legacy authentication SHALL be blocked",
  "exclusionField": "CapExclusions",
  "validationLogic": { ... },
  "requiredSettings": { ... },
  "remediationSteps": [ ... ]
}
```

**Key Fields:**
- `id` - Unique control identifier
- `exclusionField` - Type of exclusions supported ("CapExclusions" or "none")
- `validationLogic` - What constitutes compliance
- `requiredSettings` - Expected configuration values
- `remediationSteps` - Step-by-step fix instructions

### ScubaGearResultsConfigSchema.json

Defines the structure for YAML configuration files and friendly display names, including:
- Friendly names for policy requirement paths
- Valid exclusion types (Users, Groups)
- Field validation patterns (GUIDs, etc.)
- Product-specific configurations

## Understanding the Output

### Control Status Badges
- 🟢 **Pass** - Fully compliant
- 🔴 **Fail** - Non-compliant, immediate action required
- 🟡 **Warning** - Partial compliance or best practice violation
- 🔵 **Manual** - Requires human review
- ⚫ **Error** - Assessment error, review needed

### Policy Card Indicators
- ✅ **PASSES ALL CHECKS** - Fully compliant policy
- ⭐ **BEST MATCH** - Closest to compliance (recommended to fix)
- ❌ **ISSUES** - Has compliance problems

### Action Item Priorities
1. **Create Missing Policy** - High priority if no matching policies found
2. **Fix Best Match** - Medium priority if close to compliance
3. **Review Exclusions** - Low priority if justified exclusions exist

## Common Use Cases

### 1. Initial Assessment
After running ScubaGear for the first time:
```powershell
# Generate comprehensive report
.\AnalyzeScubaGearResults.ps1 `
    -ResultsPath ".\initial-scan.json" `
    -OutputPath ".\Reports\InitialAssessment.html"

# Review report in browser
# Focus on "Best Match" policies first
# Copy YAML configurations for justified exclusions
```

### 2. Remediation Tracking
After implementing fixes:
```powershell
# Run new assessment
Invoke-SCuBA -ProductNames aad -OutPath .\results

# Compare results
.\AnalyzeScubaGearResults.ps1 `
    -ResultsPath ".\results\ScubaResults_*.json" `
    -OutputPath ".\Reports\Post-Remediation.html"
```

### 3. Exclusion Management
When you have justified exclusions (break-glass accounts):
1. Run the analyzer to identify exclusions
2. Review the generated YAML in the report
3. Click "📋 Copy YAML" button
4. Paste into your `ScubaConfig.yaml` file
5. Re-run ScubaGear with the config file

## Report Features

### Copy-to-Clipboard Functionality
Each YAML configuration block includes a "📋 Copy YAML" button:
- Click to copy YAML to clipboard
- Visual feedback (turns green with ✅)
- Works in local file:// protocol
- Fallback for older browsers

### View Modes
- **Single View**: Navigate one control at a time (default)
  - Previous/Next buttons
  - Keyboard navigation (arrow keys)
  - Dropdown selector
- **All View**: See all failing controls on one page
  - Floating navigation buttons
  - Scroll to top/next/previous sections

### Responsive Design
- Clean, flat UI design
- Mobile-friendly layout
- Collapsible sections to reduce clutter
- Color-coded status indicators

## Tips & Best Practices

### For Security Analysts
1. **Start with Summary Dashboard** - Understand overall posture
2. **Focus on Critical Failures** - Address SHALL requirements first
3. **Use Best Match Policies** - Easier to fix than creating new
4. **Document Exclusions** - Always justify break-glass accounts

### For Administrators
1. **Test in Report-Only Mode** - Before enabling CA policies
2. **Use Generated YAML** - Ensures correct syntax
3. **Review Required Settings** - Understand what needs to change
4. **Follow Remediation Steps** - Numbered instructions prevent mistakes

### For Compliance Teams
1. **Save HTML Reports** - Create audit trail of assessments
2. **Monitor Progress** - Track improvement over time
3. **Review Manual Items** - Some controls need human validation
4. **Export YAML Configs** - Document approved exclusions

## Troubleshooting

### Empty Report
- Verify ResultsPath points to valid ScubaGear JSON
- Check that JSON contains AAD results
- Ensure schema files are in the same directory as the script

### Missing Remediation Steps
- Verify `ScubaGearResultsBaselineSchema.json` exists in script directory
- Check that control ID exists in schema
- Ensure schema has remediationSteps defined

### Schema Files Not Found
- Both `ScubaGearResultsBaselineSchema.json` and `ScubaGearResultsConfigSchema.json` must be in the same directory as the script
- Do not rename or move these files

### YAML Copy Not Working
- Updated script includes fallback for local files
- Try different browser if issues persist
- Manual copy is always available (Ctrl+C)

### No Exclusions Detected
- Only Conditional Access Policies show exclusions
- Control must have `exclusionField: "CapExclusions"`
- Check that policies actually have exclusions configured

## Additional Resources

- [ScubaGear Documentation](https://github.com/cisagov/ScubaGear)
- [M365 Security Configuration Baseline](https://www.cisa.gov/scuba)
- [Microsoft Entra Conditional Access](https://learn.microsoft.com/entra/identity/conditional-access/)

## Contributing

This tool is part of the SCuBA project. For issues, suggestions, or contributions, please refer to the main ScubaGear repository.

## License

This project is in the public domain within the United States, and copyright and related rights in the work worldwide are waived through the CC0 1.0 Universal public domain dedication.

## Version History

### Version 1.3 (March 2026)
- Renamed schema files to `ScubaGearResults*` to avoid conflicts with ScubaGear configuration files
- Removed BaselineSchemaPath and ConfigSchemaPath parameters - schemas now always loaded from script directory
- Moved friendly names to ScubaGearResultsConfigSchema.json for easier maintenance
- Simplified command-line usage

### Version 1.2 (March 2026)
- Added MS.AAD.3.8v1 and MS.AAD.3.9v1 policy support
- Enhanced schema-driven architecture

### Version 1.0 (November 2025)
- Initial release
- Dynamic YAML generation from best-match policies
- Interactive HTML reports
- Copy-to-clipboard functionality
- Schema-driven remediation steps
- Best-match policy detection algorithm
- Support for conditional exclusion display

---

**Note**: This tool requires ScubaGear to be run first to generate the results JSON file. It does not perform the actual security assessment, only the analysis and reporting of results.
