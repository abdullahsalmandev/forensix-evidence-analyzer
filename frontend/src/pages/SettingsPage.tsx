import { useState } from 'react'
import { SlidersHorizontal } from 'lucide-react'
import { Button, Field, Select } from '../components/ui/controls'
import { Panel, PageHeader, SectionHeader } from '../components/ui/display'
import { ConfirmationDialog } from '../components/ui/overlays'
import { usePreferences } from '../hooks/preferences-context'
import { useToast } from '../hooks/toast-context'
import { globalRoutes } from '../navigation/routes'

export function SettingsPage() {
  const { preferences, setPreference, resetPreferences } = usePreferences()
  const notify = useToast()
  const [confirmReset, setConfirmReset] = useState(false)

  return (
    <>
      <PageHeader title={globalRoutes.settings.label} icon={globalRoutes.settings.icon}
        description="Set display preferences for this browser." />
      <Panel aria-labelledby="display-preferences" className="max-w-3xl">
        <SectionHeader id="display-preferences" title="Display preferences" icon={SlidersHorizontal}
          action={<Button onClick={() => setConfirmReset(true)}>Reset defaults</Button>} />
        <div className="divide-y divide-line px-4 py-2 sm:px-5">
          <Field htmlFor="sidebar" label="Sidebar" description="Automatic collapses navigation on smaller screens.">
            <Select id="sidebar" value={preferences.sidebar} aria-describedby="sidebar-description"
              onChange={({ target }) => setPreference('sidebar',
                target.value === 'expanded' || target.value === 'collapsed' ? target.value : 'automatic')}>
              <option value="automatic">Automatic</option>
              <option value="expanded">Expanded</option>
              <option value="collapsed">Collapsed</option>
            </Select>
          </Field>
          <Field htmlFor="density" label="Display density" description="Adjust the spacing of workspace rows.">
            <Select id="density" value={preferences.density} aria-describedby="density-description"
              onChange={({ target }) => setPreference('density', target.value === 'compact' ? 'compact' : 'comfortable')}>
              <option value="comfortable">Comfortable</option>
              <option value="compact">Compact</option>
            </Select>
          </Field>
          <Field htmlFor="timezone" label="Display timezone" description="Controls the workspace clock and health timestamps.">
            <Select id="timezone" value={preferences.timezone} aria-describedby="timezone-description"
              onChange={({ target }) => setPreference('timezone', target.value === 'local' ? 'local' : 'utc')}>
              <option value="utc">UTC</option>
              <option value="local">Local timezone</option>
            </Select>
          </Field>
        </div>
      </Panel>
      <ConfirmationDialog open={confirmReset} title="Reset display preferences?"
        description="Restore automatic navigation, comfortable spacing, and UTC timestamps." confirmLabel="Reset preferences"
        onClose={() => setConfirmReset(false)}
        onConfirm={() => { resetPreferences(); notify('Display preferences reset.') }} />
    </>
  )
}
