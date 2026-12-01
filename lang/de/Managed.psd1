# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (German).
@{

    'managed.groups_unknown_key'         = "groups.psd1: unbekannter Schlüssel '{0}' (zulässig: Default, Computers)"
    'managed.groups_computers_not_table' = "groups.psd1: Computers muss eine Tabelle @{{ 'NAME' = @('Gruppe') }} sein"
    'managed.groups_empty_computer'      = 'groups.psd1: leerer Computername'
    'managed.groups_bad_group'           = "groups.psd1: ungültiger Gruppenname '{0}'"

    'managed.common_list'                = 'gemeinsame Liste'
    'managed.package_group_replaces'     = 'Paket {0}: Der Eintrag der Gruppe {1} ersetzt den Eintrag der gemeinsamen Liste.'
    'managed.package_conflict'           = "Paket {0} ist in '{1}' und '{2}' unterschiedlich beschrieben; der Eintrag aus '{1}' wird verwendet."
    'managed.unknown_period'             = "unbekannte Häufigkeit '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' ist keine Zeit wie 18:00, Mon-Fri 18:00 oder Mon,Wed 07:30 (englische Tagesnamen)'
    'managed.at_twice'                   = 'mehr als eine wmanager-at-Zeile'
    'managed.at_hourly'                  = 'ein stündlicher Job läuft jede Stunde: wmanager-at ist für tägliche und wöchentliche Jobs'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': ein wöchentlicher Job nennt einen Tag, z. B. Fri 17:00'
    'managed.job_first_time'             = 'Job {0} läuft um {1}: das erste Mal dann.'
    'managed.event_none'                 = 'ein Ereignisskript nennt sein Ereignis in einer Zeile "# wmanager-event: network" (network, wake, lock, unlock oder ein Protokoll und eine Ereignis-ID)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' ist weder network, wake, lock, unlock noch ein Protokoll und eine Ereignis-ID wie System 7040 [Quelle]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' steht zweimal da'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' ist keine Zahl von Minuten von 0 bis 1440'
    'managed.event_gap_twice'            = 'mehr als eine wmanager-event-gap-Zeile'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent ist nicht installiert.'
    'managed.agent_refused'              = 'wmanager-agent hat die Kopie des Zustands abgelehnt: {0}'
    'managed.agent_no_state'             = 'Kein von wmanager-agent geprüfter Zustand: {0}'
    'managed.agent_state'                = 'Zustand {0} des Unternehmens (Administratorliste {1}), wie wmanager-agent ihn geprüft hat: {2} Dateien.'
    'managed.agent_no_copy'              = 'Kein von wmanager-agent geprüfter Zustand des Unternehmens: nichts davon wird ausgeführt.'
    'managed.agent_waiting'              = 'wmanager-agent hat noch keinen Zustand des Unternehmens angewendet (der Computer wurde gerade angemeldet, oder der Zustand nennt ihn noch nicht): nichts auszuführen.'
    'managed.inventory_failed'           = 'Das Inventar konnte {0} nicht lesen: {1}'
    'managed.agent_settings'             = 'Die Einstellungen des Zustands {0} des Unternehmens werden verwendet.'
    'managed.agent_settings_none'        = 'Noch kein Zustand des Unternehmens: Bis einer kommt, werden die Standardwerte verwendet.'
    'managed.agent_settings_last'        = 'Die Kopie von wmanager-agent hat gerade keinen Zustand: Die Einstellungen des zuletzt angewendeten Zustands werden verwendet.'
    'managed.agent_source_password'      = 'Die Paketquelle {0} nennt für ihr Passwort das Geheimnis {1}, das jetzt nicht hier ist (die Bereitstellung läuft nicht als SYSTEM, dem die Werte gehören, oder der Agent hat es nicht): Die Quelle bleibt, wie sie ist, bis ein Lauf es hat.'
    'managed.agent_secrets_problem'      = 'wmanager-agent kann die Werte der Geheimnisse hier nicht liefern ({0}): Sie gehören SYSTEM, für die geplanten Läufe von wmanager. Hier läuft ein Skript, das eines deklariert, nicht, und eine Paketquelle mit einem solchen Passwort bleibt, wie sie ist.'
    'managed.computer_groups'            = 'Gruppen des Computers {0}: {1}.'
    'managed.computer_no_groups'         = 'Computer {0} gehört zu keiner Gruppe (nur gemeinsame Liste).'
    'managed.group_no_files'             = 'Gruppe {0} hat keine Dateien im Zustand des Unternehmens.'

    'managed.scripts_section'            = '--- Gruppenskripts ---'
    'managed.no_scripts'                 = 'Keine Skripts für die Gruppen dieses Computers.'
    'managed.script_unchanged'           = '{0}: unverändert.'
    'managed.script_starting'            = '{0}: wird gestartet.'
    'managed.retry_next_update'          = 'neuer Versuch bei der nächsten Aktualisierung'
    'managed.retry_after_hours'          = 'neuer Versuch in {0} h oder nach einer Änderung des Skripts'
    'managed.script_timeout'             = '{0}: Zeitlimit überschritten ({1} min), abgebrochen; {2}.'
    'managed.script_exit_code'           = '{0}: mit Exitcode {1} beendet; {2}.'
    'managed.script_done_reboot'         = '{0}: fertig, ein Neustart ist erforderlich.'
    'managed.script_done'                = '{0}: fertig.'
    'managed.scripts_state_failed'       = 'Der Zustand der Skripts kann nicht gespeichert werden: {0}'

    'managed.jobs_state_failed'          = 'Der Zustand der Jobs kann nicht gespeichert werden: {0}'
    'managed.job_starting'               = 'Job {0} ({1}): wird gestartet.'
    'managed.job_timeout'                = 'Job {0}: Zeitlimit überschritten ({1} min), abgebrochen.'
    'managed.job_exit_code'              = 'Job {0}: mit Exitcode {1} beendet.'
    'managed.job_done'                   = 'Job {0}: fertig.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)
    'managed.version_unknown_key'      = 'version.psd1: unbekannter Schlüssel ''{0}'' (zulässig: Version, Url, Sha256, Groups)'
    'managed.version_missing'          = 'version.psd1: {0} fehlt (eine Version braucht Version, Url und Sha256)'
    'managed.version_bad_tag'          = 'version.psd1: {0} ist keine wmanager-Version wie v0.2.0: {1}'
    'managed.version_bad_url'          = 'version.psd1: {0} muss eine https://-Adresse oder ein Pfad sein (C:\..., \\server\share\...): {1}'
    'managed.version_bad_hash'         = 'version.psd1: {0} ist kein SHA256-Hash (64 Hexadezimalziffern)'
    'managed.version_bad_group'        = 'version.psd1: ungültiger Gruppenname in Groups: ''{0}'''
    'managed.version_groups_not_table' = 'version.psd1: Groups muss jeder Gruppe eigene Version, Url und Sha256 geben'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' ist kein Name eines Geheimnisses (Buchstaben, Ziffern und _, mit einem Buchstaben am Anfang, höchstens 64)'
    'managed.secret_missing'             = 'die Konfiguration dieses Computers hat kein Geheimnis {0} (Secrets in provision.config.psd1)'
    'managed.script_not_run'             = '{0}: nicht ausgeführt: {1}; {2}.'
    'managed.job_not_run'                = 'Job {0}: nicht ausgeführt: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' ist weder user noch system'
    'managed.run_as_twice'               = 'wmanager-run-as steht mehr als einmal da'
    'managed.sessions_failed'            = 'Die angemeldeten Benutzer können nicht gelesen werden, daher warten die Skripte und Jobs, die als Benutzer laufen: {0}'
}
