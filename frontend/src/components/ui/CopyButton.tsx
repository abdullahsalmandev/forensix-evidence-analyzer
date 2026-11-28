import { Copy } from 'lucide-react'
import { useToast } from '../../hooks/toast-context'
import { IconButton } from './controls'

export function CopyButton({ value, label }: { value: string; label: string }) {
  const notify = useToast()

  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      notify('Copied to clipboard.')
    } catch {
      notify('Clipboard access is unavailable.')
    }
  }

  return <IconButton label={label} onClick={copy}><Copy aria-hidden="true" size={15} /></IconButton>
}
