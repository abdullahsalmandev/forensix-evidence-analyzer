import { generatePath } from 'react-router-dom'
import {
  Activity, Archive, FileSearch, FileText, Fingerprint, Folder, FolderOpen,
  Gavel, HardDrive, History, LayoutDashboard, ListChecks, ScanLine, ScanSearch, Search, Settings,
  Shield, Trash2, type LucideIcon,
} from 'lucide-react'

type NavigationItem = { label: string; path: string; icon: LucideIcon }
export type ModuleDefinition = NavigationItem & { description: string }

export const globalRoutes = {
  dashboard: { label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  cases: { label: 'Cases', path: '/cases', icon: Folder },
  administration: { label: 'Administration', path: '/administration', icon: Shield },
  settings: { label: 'Settings', path: '/settings', icon: Settings },
  system: { label: 'System Health', path: '/system', icon: Activity },
} satisfies Record<string, NavigationItem>

export const casePath = '/cases/:caseId'

export function caseHref(id: string, module?: string) {
  return generatePath(module ? `${casePath}/${module}` : casePath, { caseId: encodeURIComponent(id) })
}

const caseModules = {
  evidence: {
    label: 'Evidence', path: 'evidence', icon: HardDrive,
    description: 'Register, review, and verify evidence associated with a case.',
  },
  files: {
    label: 'File Explorer', path: 'files', icon: FolderOpen,
    description: 'Browse partitions, directories, and files in preserved evidence.',
  },
  deleted: {
    label: 'Deleted Files', path: 'deleted-files', icon: Trash2,
    description: 'Examine filesystem records for recoverable deleted files.',
  },
  carving: {
    label: 'File Carving', path: 'carving', icon: ScanLine,
    description: 'Locate and recover file content by byte signature.',
  },
  signatures: {
    label: 'Signature Analysis', path: 'signatures', icon: FileSearch,
    description: 'Compare file signatures with extensions and declared types.',
  },
  hashes: {
    label: 'Hash Analysis', path: 'hashes', icon: Fingerprint,
    description: 'Compare file digests with known-good and known-bad hash sets.',
  },
  yara: {
    label: 'YARA Scanner', path: 'yara', icon: ScanSearch,
    description: 'Evaluate authorized forensic content against YARA rules.',
  },
  artifacts: {
    label: 'Artifacts', path: 'artifacts', icon: Archive,
    description: 'Review artifacts extracted from supported evidence sources.',
  },
  timeline: {
    label: 'Timeline', path: 'timeline', icon: History,
    description: 'Review timestamped events and trace them to their source.',
  },
  search: {
    label: 'Search', path: 'search', icon: Search,
    description: 'Find keywords and patterns within indexed case evidence.',
  },
  findings: {
    label: 'Findings', path: 'findings', icon: ListChecks,
    description: 'Record investigation findings with references to supporting evidence.',
  },
  custody: {
    label: 'Chain of Custody', path: 'custody', icon: Gavel,
    description: 'Review custody records and verify the integrity of recorded transfers.',
  },
  reports: {
    label: 'Reports', path: 'reports', icon: FileText,
    description: 'Assemble an examination report from attributed case records.',
  },
} satisfies Record<string, ModuleDefinition>

export const modules = Object.values(caseModules)

export const navigationGroups = [
  { label: 'Workspace', items: [globalRoutes.dashboard, globalRoutes.cases, caseModules.evidence] },
  { label: 'Investigation', items: [
    caseModules.files, caseModules.deleted, caseModules.carving, caseModules.signatures,
    caseModules.hashes, caseModules.yara, caseModules.artifacts, caseModules.timeline,
    caseModules.search, caseModules.findings,
  ] },
  { label: 'Accountability', items: [caseModules.custody, caseModules.reports] },
  { label: 'System', items: [globalRoutes.administration, globalRoutes.settings, globalRoutes.system] },
]
