import { Outlet, redirect } from 'react-router-dom';

import { FourZeroFourAuthenticated } from '@/components/error/404';
import { FiveZeroZero } from '@/components/error/500';
import { scanPostureApiAction } from '@/components/scan-configure-forms/ComplianceScanConfigureForm';
import { scanMalwareApiAction } from '@/components/scan-configure-forms/MalwareScanConfigureForm';
import { scanSecretApiAction } from '@/components/scan-configure-forms/SecretScanConfigureForm';
import { actionStopScan } from '@/components/scan-configure-forms/StopScanForm';
import { scanVulnerabilityApiAction } from '@/components/scan-configure-forms/VulnerabilityScanConfigureForm';
import { module as logoutAction } from '@/features/auth/data-components/logoutAction';
import { authenticatedRootLoader } from '@/features/common/data-component/authenticatedRoot/authenticatedRootLoader';
import { action as downloadSBOMAction } from '@/features/common/data-component/downloadSBOMAction';
import { action as downloadScanAction } from '@/features/common/data-component/downloadScanAction';
import { action as markDfMessageReadAction } from '@/features/common/data-component/markDfMessageReadAction';
import { registryConnectorActionApi } from '@/features/common/data-component/RegistryConnectorForm';
import { searchCloudFiltersApiLoader } from '@/features/common/data-component/searchCloudFiltersApiLoader';
import { RootLayout } from '@/features/common/RootLayout';
import { module as ciem } from '@/features/ciem/pages/CIEMView';
import { module as effectiveAccess } from '@/features/ciem/pages/EffectiveAccess';
import { module as complianceExplorer } from '@/features/compliance/pages/ComplianceExplorer';
import { module as compliancePacks } from '@/features/compliance/pages/CompliancePacks';
import { module as complianceReport } from '@/features/compliance/pages/ComplianceReport';
import { module as aiPosture } from '@/features/ai-spm/pages/AIPosture';
import { module as aspm } from '@/features/code/pages/ASPM';
import { module as ciGate } from '@/features/code/pages/CIGate';
import { module as codeToCloud } from '@/features/code/pages/CodeToCloud';
import { module as codeSecurity } from '@/features/code/pages/CodeSecurity';
import { module as repositoryScan } from '@/features/code/pages/RepositoryScan';
import { module as driftDetection } from '@/features/drift/pages/DriftDetection';
import { module as dspm } from '@/features/dspm/pages/DSPM';
import { module as exposureManagement } from '@/features/exposure/pages/ExposureManagement';
import { module as aiAnalyst } from '@/features/investigation/pages/AIAnalyst';
import { module as investigation } from '@/features/investigation/pages/Investigation';
import { module as businessRisk } from '@/features/exposure/pages/BusinessRisk';
import { module as cloudCost } from '@/features/finops/pages/CloudCost';
import { module as dataFlow } from '@/features/dataflow/pages/DataFlow';
import { module as pentestManagement } from '@/features/pentest/pages/PentestManagement';
import { module as qbr } from '@/features/qbr/pages/QBR';
import { module as attackCoverage } from '@/features/toxic/pages/AttackCoverage';
import { module as attackPaths } from '@/features/toxic/pages/AttackPaths';
import { module as issues } from '@/features/toxic/pages/Issues';
import { module as reports } from '@/features/reports/pages/Reports';
import { module as runtimeProtection } from '@/features/runtime/pages/RuntimeProtection';
import { module as threatHunt } from '@/features/hunt/pages/ThreatHunt';
import { module as iacScan } from '@/features/iac/pages/IaCScan';
import { module as automationRules } from '@/features/automation/pages/AutomationRules';
import { module as demoData } from '@/features/demo/pages/DemoData';
import { module as policyManagement } from '@/features/policy/pages/PolicyManagement';
import { module as softwareComposition } from '@/features/sca/pages/SoftwareComposition';
import { module as supplyChain } from '@/features/sca/pages/SupplyChain';
import { module as toxicCombinations } from '@/features/toxic/pages/ToxicCombinations';
import { module as autoFix } from '@/features/remediation/pages/AutoFix';
import { module as remediationBoard } from '@/features/remediation/pages/RemediationBoard';
import { module as securityOverview } from '@/features/security-overview/pages/SecurityOverview';
import { module as iocMatches } from '@/features/threat-intel/pages/IOCMatchesView';
import { module as threatIntelExplorer } from '@/features/threat-intel/pages/ThreatIntelExplorer';
import { module as threatIntelSources } from '@/features/threat-intel/pages/ThreatIntelSources';
import { module as threatIntel } from '@/features/threat-intel/pages/ThreatIntelView';
import { module as dashboard } from '@/features/dashboard/pages/Dashboard';
import { module as integrationsLayout } from '@/features/integrations/layouts/IntegrationsLayout';
import { module as aiIntegrationAdd } from '@/features/integrations/pages/AIIntegrationAdd';
import { module as aiIntegrationList } from '@/features/integrations/pages/AIIntegrationList';
import { module as createReport } from '@/features/integrations/pages/CreateReport';
import { module as downloadReport } from '@/features/integrations/pages/DownloadReport';
import { module as addIntegration } from '@/features/integrations/pages/IntegrationAdd';
import { module as integrations } from '@/features/integrations/pages/Integrations';
import { module as malwareClassesForScan } from '@/features/malwares/data-components/malwareScanClassesApiLoader';
import { module as malwareRulesForScan } from '@/features/malwares/data-components/malwareScanRulesApiLoader';
import { module as malware } from '@/features/malwares/pages/Malware';
import { module as malwareDetails } from '@/features/malwares/pages/MalwareDetailModal';
import { module as malwareScanResults } from '@/features/malwares/pages/MalwareScanResults';
import { module as malwareScans } from '@/features/malwares/pages/MalwareScans';
import { module as uniqueMalwares } from '@/features/malwares/pages/UniqueMalwares';
import {
  ConnectorsLayout,
  connectorsLoader,
} from '@/features/onboard/layouts/ConnectorsLayout';
import { OnboardLayout } from '@/features/onboard/layouts/OnboardLayout';
import { module as chooseScan } from '@/features/onboard/pages/ChooseScan';
import { module as complianceScanSummary } from '@/features/onboard/pages/ComplianceScanSummary';
import { module as configureScanForm } from '@/features/onboard/pages/ConfigureScanForm';
import { module as connector } from '@/features/onboard/pages/Connector';
import { AddConnector } from '@/features/onboard/pages/connectors/AddConnectors';
import { module as myConnectors } from '@/features/onboard/pages/connectors/MyConnectors';
import { module as malwareScanSumary } from '@/features/onboard/pages/MalwareScanSummary';
import { module as scanInProgress } from '@/features/onboard/pages/ScanInProgress';
import { module as secretScanSumary } from '@/features/onboard/pages/SecretScanSummary';
import { module as vulnerabilityScanSumary } from '@/features/onboard/pages/VulnerabilityScanSummary';
import { toggleControlApiAction } from '@/features/postures/data-component/toggleControlApiAction';
import { module as postureConnectorLayout } from '@/features/postures/layouts/PostureConnectorLayout';
import { module as postureAddAccounts } from '@/features/postures/pages/AccountAdd';
import { module as postureAccounts } from '@/features/postures/pages/Accounts';
import { module as posture } from '@/features/postures/pages/Posture';
import { module as postureCloudDetails } from '@/features/postures/pages/PostureCloudDetailModal';
import { module as postureCloudScanResults } from '@/features/postures/pages/PostureCloudScanResults';
import { module as postureDetails } from '@/features/postures/pages/PostureDetailModal';
import { module as postureScanResults } from '@/features/postures/pages/PostureScanResults';
import { module as registries } from '@/features/registries/pages/Registries';
import { module as registryAccounts } from '@/features/registries/pages/RegistryAccounts';
import { module as registryImages } from '@/features/registries/pages/RegistryImages';
import { module as registryImageTags } from '@/features/registries/pages/RegistryImageTags';
import { module as secretRulesForScan } from '@/features/secrets/data-components/secretScanRulesApiLoader';
import { module as secret } from '@/features/secrets/pages/Secret';
import { module as secretDetails } from '@/features/secrets/pages/SecretDetailModal';
import { module as secretScanResults } from '@/features/secrets/pages/SecretScanResults';
import { module as secretScans } from '@/features/secrets/pages/SecretScans';
import { module as uniqueSecrets } from '@/features/secrets/pages/UniqueSecrets';
import { module as connectorInstructions } from '@/features/settings/pages/ConnectorInstructions';
import { module as postureControls } from '@/features/settings/pages/controls/Controls';
import { module as diagnosticLogs } from '@/features/settings/pages/DiagnosticLogs';
import { module as emailConfiguration } from '@/features/settings/pages/EmailConfiguration';
import { module as malwareFeeds } from '@/features/settings/pages/feeds/MalwareFeeds';
import { module as malwareRuleDetailModal } from '@/features/settings/pages/feeds/MalwareRuleDetailModal';
import { module as secretFeeds } from '@/features/settings/pages/feeds/SecretFeeds';
import { module as secretRuleDetailModal } from '@/features/settings/pages/feeds/SecretRuleDetailModal';
import { module as globalSettings } from '@/features/settings/pages/GlobalSettings';
import { module as scanHistoryAndDbManagement } from '@/features/settings/pages/ScanHistoryAndDbManagement';
import { module as scheduledJobs } from '@/features/settings/pages/ScheduledJobs';
import { module as settings } from '@/features/settings/pages/Settings';
import { module as userAuditLogs } from '@/features/settings/pages/UserAuditLogs';
import { module as userManagement } from '@/features/settings/pages/UserManagement';
import { module as threatGraph } from '@/features/threat-graph/pages/ThreatGraph';
import { module as topologyLoader } from '@/features/topology/data-components/topologyLoader';
import { module as cloudResourceTable } from '@/features/topology/pages/CloudResourceTable';
import { module as inventory } from '@/features/topology/pages/Inventory';
import { module as visual } from '@/features/topology/pages/ViewType';
import { module as runtimeBom } from '@/features/vulnerabilities/pages/RuntimeBom';
import { module as uniqueVulnerabilities } from '@/features/vulnerabilities/pages/UniqueVulnerabilities';
import { module as vulnerability } from '@/features/vulnerabilities/pages/Vulnerability';
import { module as vulnerabilityDetails } from '@/features/vulnerabilities/pages/VulnerabilityDetailModal';
import { module as vulnerabilityScanResults } from '@/features/vulnerabilities/pages/VulnerabilityScanResults';
import { module as vulnerabilityScans } from '@/features/vulnerabilities/pages/VulnerabilityScans';
import { CustomRouteObject } from '@/utils/router';

export const privateRoutes: CustomRouteObject[] = [
  {
    path: '/onboard',
    id: 'onboard',
    errorElement: <FiveZeroZero />,
    element: <OnboardLayout />,
    loader: authenticatedRootLoader,
    children: [
      {
        index: true,
        loader: () => redirect('/onboard/connectors', 302),
      },
      {
        path: 'connectors',
        element: <ConnectorsLayout />,
        loader: connectorsLoader,
        children: [
          {
            path: 'add-connectors',
            element: <AddConnector />,
            meta: { title: 'Add Connectors' },
          },
          {
            path: 'my-connectors',
            ...myConnectors,
            meta: { title: 'My Connectors' },
          },
        ],
      },
      {
        path: 'instructions',
        element: <Outlet />,
        children: [
          {
            path: ':connectorType',
            ...connector,
          },
        ],
      },
      {
        path: 'scan',
        children: [
          {
            path: 'choose',
            ...chooseScan,
            meta: { title: 'Choose scan type' },
          },
          {
            path: 'configure/:scanType',
            ...configureScanForm,
            meta: { title: 'Configure Scan' },
          },
          {
            path: 'view-summary/:scanType/:nodeType/:bulkScanId',
            ...complianceScanSummary,
            meta: { title: 'Summary Compliance Scan' },
          },
          {
            path: 'view-summary/VulnerabilityScan/:nodeType/:bulkScanId',
            ...vulnerabilityScanSumary,
            meta: { title: 'Summary Vulnerability Scan' },
          },
          {
            path: 'view-summary/SecretScan/:nodeType/:bulkScanId',
            ...secretScanSumary,
            meta: { title: 'Summary Secret Scan' },
          },
          {
            path: 'view-summary/MalwareScan/:nodeType/:bulkScanId',
            ...malwareScanSumary,
            meta: { title: 'Summary Malware Scan' },
          },
          {
            path: 'view-summary/running/:nodeType/:scanType/:bulkScanId',
            ...scanInProgress,
            meta: { title: 'Scan Summary' },
          },
        ],
      },
      {
        path: '*',
        element: <FourZeroFourAuthenticated />,
      },
    ],
  },
  {
    path: '/',
    id: 'root',
    loader: authenticatedRootLoader,
    element: <RootLayout />,
    errorElement: <FiveZeroZero />,
    children: [
      {
        index: true,
        loader: () => redirect('/dashboard', 302),
      },
      {
        path: 'dashboard',
        ...dashboard,
        meta: { title: 'Dashboard' },
      },
      {
        path: 'security-overview',
        ...securityOverview,
        meta: { title: 'Security Overview' },
      },
      {
        path: 'issues',
        ...issues,
        meta: { title: 'Issues' },
      },
      {
        path: 'ai-analyst',
        ...aiAnalyst,
        meta: { title: 'AI Security Analyst' },
      },
      {
        path: 'business-risk',
        ...businessRisk,
        meta: { title: 'Business Risk' },
      },
      {
        path: 'cloud-cost',
        ...cloudCost,
        meta: { title: 'Cloud Cost · FinOps' },
      },
      {
        path: 'data-flow',
        ...dataFlow,
        meta: { title: 'Data Flow · Cloud Topology' },
      },
      {
        path: 'pentest',
        ...pentestManagement,
        meta: { title: 'Pentest Management' },
      },
      {
        path: 'qbr',
        ...qbr,
        meta: { title: 'Quarterly Business Review' },
      },
      {
        path: 'auto-fix',
        ...autoFix,
        meta: { title: 'AI Auto-Fix' },
      },
      {
        path: 'attack-paths',
        ...attackPaths,
        meta: { title: 'Attack Paths' },
      },
      {
        path: 'code-to-cloud',
        ...codeToCloud,
        meta: { title: 'Code-to-Cloud' },
      },
      {
        path: 'ci-gate',
        ...ciGate,
        meta: { title: 'CI/CD Security Gate' },
      },
      {
        path: 'compliance',
        ...complianceReport,
        meta: { title: 'Compliance' },
      },
      {
        path: 'compliance-explorer',
        ...complianceExplorer,
        meta: { title: 'Compliance Explorer' },
      },
      {
        path: 'ciem',
        ...ciem,
        meta: { title: 'Identities (CIEM)' },
      },
      {
        path: 'effective-access',
        ...effectiveAccess,
        meta: { title: 'Effective Access' },
      },
      {
        path: 'threat-intel',
        ...threatIntel,
        meta: { title: 'Threat Intel' },
      },
      {
        path: 'threat-intel-explorer',
        ...threatIntelExplorer,
        meta: { title: 'Threat Intel Explorer' },
      },
      {
        path: 'threat-intel-sources',
        ...threatIntelSources,
        meta: { title: 'Threat Intel Sources' },
      },
      {
        path: 'exposure',
        ...exposureManagement,
        meta: { title: 'Exposure Management' },
      },
      {
        path: 'toxic-combinations',
        ...toxicCombinations,
        meta: { title: 'Toxic Combinations' },
      },
      {
        path: 'threat-hunt',
        ...threatHunt,
        meta: { title: 'Threat Hunting' },
      },
      {
        path: 'runtime',
        ...runtimeProtection,
        meta: { title: 'Runtime Protection (CDR)' },
      },
      {
        path: 'attack-coverage',
        ...attackCoverage,
        meta: { title: 'ATT&CK Coverage' },
      },
      {
        path: 'investigation',
        ...investigation,
        meta: { title: 'Incident Investigation' },
      },
      {
        path: 'drift',
        ...driftDetection,
        meta: { title: 'Drift Detection' },
      },
      {
        path: 'reports',
        ...reports,
        meta: { title: 'Reports' },
      },
      {
        path: 'sca',
        ...softwareComposition,
        meta: { title: 'Software Composition (SCA)' },
      },
      {
        path: 'supply-chain',
        ...supplyChain,
        meta: { title: 'Supply Chain Security' },
      },
      {
        path: 'aspm',
        ...aspm,
        meta: { title: 'Application Posture (ASPM)' },
      },
      {
        path: 'iac',
        ...iacScan,
        meta: { title: 'IaC Scanning' },
      },
      {
        path: 'ai-spm',
        ...aiPosture,
        meta: { title: 'AI Security Posture' },
      },
      {
        path: 'code',
        ...codeSecurity,
        meta: { title: 'Code Security (SAST)' },
      },
      {
        path: 'repo-scan',
        ...repositoryScan,
        meta: { title: 'Repository Scanning' },
      },
      {
        path: 'dspm',
        ...dspm,
        meta: { title: 'Data Security (DSPM)' },
      },
      {
        path: 'policies',
        ...policyManagement,
        meta: { title: 'Policy Management' },
      },
      {
        path: 'demo-data',
        ...demoData,
        meta: { title: 'Demo Data' },
      },
      {
        path: 'automation',
        ...automationRules,
        meta: { title: 'Automation Rules' },
      },
      {
        path: 'compliance-packs',
        ...compliancePacks,
        meta: { title: 'Compliance Packs' },
      },
      {
        path: 'ioc-matches',
        ...iocMatches,
        meta: { title: 'Malware IOC Matches' },
      },
      {
        path: 'remediation',
        ...remediationBoard,
        meta: { title: 'Remediation' },
      },
      {
        path: 'inventory',
        ...inventory,
        children: [
          {
            index: true,
            loader: () => redirect('/inventory/compute/cloud_provider/graph', 301),
          },
          {
            path: 'compute/:viewType/:visualLayout',
            ...visual,
            meta: { title: 'Inventory | Cloud' },
          },
          {
            path: 'cloud_resource',
            ...cloudResourceTable,
            meta: { title: 'Inventory | Cloud Resource' },
          },
        ],
      },
      {
        path: 'threatgraph',
        ...threatGraph,
        meta: { title: 'Threat Graph' },
      },
      // registries
      {
        path: 'registries',
        ...registries,
        meta: { title: 'Registries' },
      },
      {
        path: 'registries/:account',
        ...registryAccounts,
        meta: { title: 'Registry Account' },
      },
      {
        path: 'registries/images/:account/:nodeId',
        ...registryImages,
        meta: { title: 'Registries Images' },
      },
      {
        path: 'registries/imagetags/:account/:nodeId/:imageId',
        ...registryImageTags,
        meta: { title: 'Registries Image Tags' },
      },
      // integrations
      {
        path: 'integrations',
        ...integrations,
        meta: { title: 'Integrations' },
      },
      {
        path: 'integrations/notifications/add',
        ...integrationsLayout,
        meta: { title: 'Add Notifications' },
        children: [
          {
            path: ':integrationType',
            ...addIntegration,
            meta: { title: 'Add Integration' },
          },
        ],
      },
      {
        path: 'integrations/seim/add',
        ...integrationsLayout,
        meta: { title: 'Add Notifications' },
        children: [
          {
            path: ':integrationType',
            ...addIntegration,
            meta: { title: 'Add Integration' },
          },
        ],
      },
      {
        path: 'integrations/ticketing/add',
        ...integrationsLayout,
        meta: { title: 'Add Notifications' },
        children: [
          {
            path: ':integrationType',
            ...addIntegration,
            meta: { title: 'Add Integration' },
          },
        ],
      },
      {
        path: 'integrations/archival/add',
        ...integrationsLayout,
        meta: { title: 'Add Notifications' },
        children: [
          {
            path: ':integrationType',
            ...addIntegration,
            meta: { title: 'Add Integration' },
          },
        ],
      },
      // report
      {
        path: 'integrations/download/report',
        ...downloadReport,
        meta: { title: 'Download Report' },
        children: [
          {
            path: 'create',
            ...createReport,
            meta: { title: 'Create Report' },
          },
        ],
      },
      // Gen AI
      {
        path: 'integrations/gen-ai/:integrationType?',
        ...aiIntegrationList,
        meta: { title: 'ThreatRx - Generative AI Integrations' },
        children: [
          {
            path: 'add',
            ...aiIntegrationAdd,
            meta: { title: 'Add Gen AI Integration' },
          },
        ],
      },
      // vulnerability
      {
        path: 'vulnerability',
        ...vulnerability,
        meta: { title: 'Vulnerability' },
      },
      {
        path: 'vulnerability/scans',
        ...vulnerabilityScans,
        meta: { title: 'Vulnerability Scans' },
      },
      {
        path: 'vulnerability/scan-results/:scanId',
        ...vulnerabilityScanResults,
        meta: { title: 'Vulnerability Scan Results' },
        id: 'vulnerability-scan-results',
        children: [
          {
            path: ':cveId',
            ...vulnerabilityDetails,
            meta: { title: 'Vulnerability Details' },
          },
        ],
      },
      {
        path: 'vulnerability/unique-vulnerabilities',
        ...uniqueVulnerabilities,
        meta: { title: 'Unique Vulnerabilities' },
        children: [
          {
            path: ':cveId',
            ...vulnerabilityDetails,
            meta: { title: 'Unique Vulnerability Details' },
          },
        ],
      },
      {
        path: 'vulnerability/rbom',
        ...runtimeBom,
        meta: { title: 'Runtime BOM' },
      },
      // secrets
      {
        path: 'secret',
        ...secret,
        meta: { title: 'Secret' },
      },
      {
        path: 'secret/scans',
        ...secretScans,
        meta: { title: 'Secret Scans' },
      },
      {
        path: 'secret/scan-results/:scanId',
        ...secretScanResults,
        meta: { title: 'Secret Scan Results' },
        id: 'secret-scan-results',
        children: [
          {
            path: ':secretId',
            ...secretDetails,
            meta: { title: 'Secret Details' },
          },
        ],
      },
      {
        path: 'secret/unique-secrets',
        ...uniqueSecrets,
        meta: { title: 'Unique Secrets' },
        children: [
          {
            path: ':secretId',
            ...secretDetails,
            meta: { title: 'Unique Secret Details' },
          },
        ],
      },
      // malware
      {
        path: 'malware',
        ...malware,
        meta: { title: 'Malware' },
      },
      {
        path: 'malware/scans',
        ...malwareScans,
        meta: { title: 'Malware Scans' },
      },
      {
        path: 'malware/scan-results/:scanId',
        ...malwareScanResults,
        meta: { title: 'Malware Scan Results' },
        children: [
          {
            path: ':malwareId',
            ...malwareDetails,
            meta: { title: 'Malware Details' },
          },
        ],
      },
      {
        path: 'malware/unique-malwares',
        ...uniqueMalwares,
        meta: { title: 'Unique Malwares' },
        children: [
          {
            path: ':malwareId',
            ...malwareDetails,
            meta: { title: 'Unique Malware Details' },
          },
        ],
      },
      // posture
      {
        path: 'posture',
        ...posture,
        meta: { title: 'Posture' },
      },
      {
        path: 'posture/add-connection',
        ...postureConnectorLayout,
        children: [
          {
            path: ':account',
            ...postureAddAccounts,
            meta: { title: 'Posture Add Account' },
          },
        ],
      },
      {
        path: 'posture/scan-results/:nodeType/:scanId',
        ...postureScanResults,
        meta: { title: 'Posture Scans Results' },
        id: 'posture-scan-results',
        children: [
          {
            path: ':complianceId',
            ...postureDetails,
            meta: { title: 'Posture Details' },
          },
        ],
      },
      {
        path: 'posture/cloud/scan-results/:nodeType/:scanId',
        ...postureCloudScanResults,
        meta: { title: 'Posture Scans Results' },
        id: 'posture-cloud-scan-results',
        children: [
          {
            path: ':complianceId',
            ...postureCloudDetails,
            meta: { title: 'Posture Details' },
          },
        ],
      },
      {
        path: 'posture/accounts/:nodeType',
        ...postureAccounts,
        meta: { title: 'Posture Accounts' },
      },
      {
        path: 'settings',
        ...settings,
        meta: { title: 'Settings' },
        children: [
          {
            index: true,
            loader: () => redirect('/settings/user-management', 302),
          },
          {
            path: 'diagnostic-logs',
            ...diagnosticLogs,
            meta: { title: 'Diagnostic Logs' },
          },
          {
            path: 'user-management',
            ...userManagement,
            meta: { title: 'User Management' },
          },
          {
            path: 'scan-history-and-db-management',
            ...scanHistoryAndDbManagement,
            meta: { title: 'Scan History & Threat intel' },
          },
          {
            path: 'scheduled-jobs',
            ...scheduledJobs,
            meta: { title: 'Scheduled Jobs' },
          },
          {
            path: 'user-audit-logs',
            ...userAuditLogs,
            meta: { title: 'User Audit Logs' },
          },
          {
            path: 'email-configuration',
            ...emailConfiguration,
            meta: { title: 'Email Configuration' },
          },
          {
            path: 'global-settings',
            ...globalSettings,
            meta: { title: 'Global Settings' },
          },
          {
            path: 'connection-instructions',
            ...connectorInstructions,
            meta: { title: 'Connector Instructions' },
          },
          {
            path: 'connection-instructions/:connectorType',
            ...connectorInstructions,
          },
          {
            path: 'feeds/secret',
            ...secretFeeds,
            meta: { title: 'Secret rules management' },
            children: [
              {
                path: ':ruleId',
                ...secretRuleDetailModal,
                meta: { title: 'Secret rule' },
              },
            ],
          },
          {
            path: 'feeds/malware',
            ...malwareFeeds,
            meta: { title: 'Malware rules management' },
            children: [
              {
                path: ':ruleId',
                ...malwareRuleDetailModal,
                meta: { title: 'Malware rule' },
              },
            ],
          },
          {
            path: 'posture/controls/:nodeType',
            ...postureControls,
            meta: { title: 'Posture controls management' },
          },
        ],
      },
      {
        path: '*',
        element: <FourZeroFourAuthenticated />,
      },
    ],
  },
  {
    path: '/data-component',
    children: [
      {
        path: 'scan/vulnerability',
        action: scanVulnerabilityApiAction,
      },
      {
        path: 'scan/secret',
        action: scanSecretApiAction,
      },
      {
        path: 'scan/malware',
        action: scanMalwareApiAction,
      },
      {
        path: 'scan/posture',
        action: scanPostureApiAction,
      },
      {
        path: 'scan/stop/:scanType',
        action: actionStopScan,
      },
      {
        path: 'registries/add-connector',
        action: registryConnectorActionApi,
      },
      {
        path: 'list/controls/:nodeType/:checkType',
        action: toggleControlApiAction,
      },
      {
        path: 'search/cloud/filters/:scanId',
        loader: searchCloudFiltersApiLoader,
      },
      {
        path: 'inventory',
        ...topologyLoader,
      },
      {
        path: 'auth/logout',
        ...logoutAction,
      },
      {
        path: 'scan/download',
        action: downloadScanAction,
      },
      {
        path: 'sbom/download',
        action: downloadSBOMAction,
      },
      {
        path: 'secret/rules/scan/:scanId',
        ...secretRulesForScan,
      },
      {
        path: 'malware/rules/scan/:scanId',
        ...malwareRulesForScan,
      },
      {
        path: 'malware/classes/scan/:scanId',
        ...malwareClassesForScan,
      },
      {
        path: 'mark-df-message-read',
        action: markDfMessageReadAction,
      },
    ],
  },
];
