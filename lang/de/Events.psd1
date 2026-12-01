# Meldungen der Ereignisskripte (Invoke-Event.ps1, lib\Managed.ps1).
@{
    'events.starting'          = '{0} ({1}): wird gestartet.'
    'events.script_done'       = '{0}: erledigt.'
    'events.script_exit_code'  = '{0}: mit Exitcode {1} beendet.'
    'events.script_timeout'    = '{0}: Zeitlimit ({1} Min.) überschritten, gestoppt.'
    'events.script_not_run'    = '{0}: nicht ausgeführt: {1}.'
    'events.script_restart'    = '{0}: erledigt; es verlangt einen Neustart, der bei einem Ereignis nicht gemacht wird.'
    'events.run_failed'        = 'Das Ereignisskript {0} wurde abgebrochen: {1}'
    'events.no_copy'           = 'Kein Zustand des Unternehmens von wmanager-agent: das Ereignisskript {0} lief nicht.'
    'events.busy'              = 'Das Ereignisskript {0} lief nicht: ein anderes lief nach {1} min noch.'
    'events.not_here'          = '{0}: kein Ereignisskript dieses Computers mehr; der nächste stündliche Lauf entfernt seine Aufgaben.'
    'events.changed'           = '{0}: seine Ereignisse haben sich geändert; der nächste stündliche Lauf legt seine Aufgaben neu an.'
}
