# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Italian).
@{


    'managed.common_list'                = 'elenco comune'
    'managed.package_group_replaces'     = 'Pacchetto {0}: la voce del gruppo {1} sostituisce quella dell''elenco comune.'
    'managed.package_conflict'           = 'Il pacchetto {0} è descritto in modo diverso in ''{1}'' e ''{2}''; viene usata la voce di ''{1}''.'
    'managed.unknown_period'             = 'frequenza sconosciuta ''{0}'''
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' non è un orario come 18:00, Mon-Fri 18:00 o Mon,Wed 07:30 (nomi dei giorni in inglese)'
    'managed.at_twice'                   = 'più di una riga wmanager-at'
    'managed.at_hourly'                  = 'un job orario gira ogni ora: wmanager-at è per i job giornalieri e settimanali'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': un job settimanale indica un giorno, es. Fri 17:00'
    'managed.job_first_time'             = 'Il job {0} gira alle {1}: la prima volta allora.'
    'managed.event_none'                 = 'uno script di evento nomina il suo evento in una riga "# wmanager-event: network" (network, wake, lock, unlock, o un registro e un ID evento)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' non è network, wake, lock, unlock né un registro e un ID evento come System 7040 [origine]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' compare due volte'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' non è un numero di minuti da 0 a 1440'
    'managed.event_gap_twice'            = 'più di una riga wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent non è installato.'
    'managed.agent_refused'              = 'wmanager-agent ha rifiutato la copia dello stato: {0}'
    'managed.agent_no_state'             = 'Nessuno stato verificato da wmanager-agent: {0}'
    'managed.agent_state'                = 'Stato {0} dell''azienda (elenco degli amministratori {1}), come l''ha verificato wmanager-agent: {2} file.'
    'managed.agent_no_copy'              = 'Nessuno stato dell''azienda verificato da wmanager-agent: non se ne esegue nulla.'
    'managed.agent_waiting'              = 'wmanager-agent non ha ancora applicato alcuno stato dell''azienda (il computer è appena stato registrato, o lo stato non lo indica ancora): niente da eseguire.'
    'managed.inventory_failed'           = 'L''inventario non ha potuto leggere {0}: {1}'
    'managed.agent_settings'             = 'Si usano le impostazioni dello stato {0} dell''azienda.'
    'managed.agent_settings_none'        = 'Ancora nessuno stato dell''azienda: si usano i valori predefiniti finché non ne arriva uno.'
    'managed.agent_settings_last'        = 'La copia di wmanager-agent non ha uno stato ora: si usano le impostazioni dell''ultimo stato applicato.'
    'managed.agent_source_password'      = 'L''origine dei pacchetti {0} indica per la sua password il segreto {1}, che ora non è qui (il provisioning non viene eseguito come SYSTEM, a cui appartengono i valori, o l''agente non ce l''ha): l''origine resta com''è fino a un''esecuzione che ce l''ha.'
    'managed.agent_secrets_problem'      = 'wmanager-agent non può dare qui i valori dei segreti ({0}): appartengono a SYSTEM, per le esecuzioni pianificate di wmanager. Qui uno script che ne dichiara uno non viene eseguito, e un''origine dei pacchetti la cui password è uno di essi resta com''è.'
    'managed.computer_groups'            = 'Gruppi del computer {0}: {1}.'
    'managed.computer_no_groups'         = 'Il computer {0} non appartiene a nessun gruppo (solo elenco comune).'
    'managed.group_no_files'             = 'Il gruppo {0} non ha file nello stato dell''azienda.'

    'managed.scripts_section'            = '--- Script dei gruppi ---'
    'managed.no_scripts'                 = 'Nessuno script per i gruppi di questo computer.'
    'managed.script_unchanged'           = '{0}: invariato.'
    'managed.script_starting'            = '{0}: avvio.'
    'managed.retry_next_update'          = 'nuovo tentativo al prossimo aggiornamento'
    'managed.retry_after_hours'          = 'nuovo tentativo tra {0} h o dopo una modifica dello script'
    'managed.script_timeout'             = '{0}: tempo scaduto ({1} min), interrotto; {2}.'
    'managed.script_exit_code'           = '{0}: terminato con codice di uscita {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: completato, è necessario un riavvio.'
    'managed.script_done'                = '{0}: completato.'
    'managed.scripts_state_failed'       = 'Impossibile salvare lo stato degli script: {0}'

    'managed.jobs_state_failed'          = 'Impossibile salvare lo stato dei job: {0}'
    'managed.job_starting'               = 'Job {0} ({1}): avvio.'
    'managed.job_timeout'                = 'Job {0}: tempo scaduto ({1} min), interrotto.'
    'managed.job_exit_code'              = 'Job {0}: terminato con codice di uscita {1}.'
    'managed.job_done'                   = 'Job {0}: completato.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' non è un nome di segreto (lettere, cifre e _, iniziando con una lettera, al massimo 64)'
    'managed.secret_missing'             = 'la configurazione di questo computer non ha il segreto {0} (Secrets in provision.config.psd1)'
    'managed.script_not_run'             = '{0}: non eseguito: {1}; {2}.'
    'managed.job_not_run'                = 'Job {0}: non eseguito: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' non è né user né system'
    'managed.run_as_twice'               = 'wmanager-run-as compare più di una volta'
    'managed.sessions_failed'            = 'Impossibile leggere gli utenti connessi, quindi gli script e i job eseguiti come utente attendono: {0}'
    'profiles.removed'                       = 'Rimosso il profilo {0} {1}: il suo script {2} non è più di questo computer.'
    'profiles.remove_failed'                 = 'Il profilo {0} {1} non è stato rimosso ({2}); la prossima esecuzione riprova.'
    'profiles.read_failed'                   = 'La registrazione dei profili di rete creati da wmanager non si legge ({0}); ora non ne viene rimosso nessuno.'
}
