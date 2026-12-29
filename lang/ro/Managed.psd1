# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Romanian).
@{


    'managed.common_list'                = 'lista comună'
    'managed.package_group_replaces'     = 'Pachetul {0}: intrarea grupului {1} înlocuiește intrarea din lista comună.'
    'managed.package_conflict'           = "Pachetul {0} este descris diferit în '{1}' și '{2}'; se folosește intrarea din '{1}'."
    'managed.unknown_period'             = "frecvență necunoscută '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' nu este o oră ca 18:00, Mon-Fri 18:00 sau Mon,Wed 07:30 (nume de zile în engleză)'
    'managed.at_twice'                   = 'mai mult de o linie wmanager-at'
    'managed.at_hourly'                  = 'o sarcină orară rulează în fiecare oră: wmanager-at este pentru sarcinile zilnice și săptămânale'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': o sarcină săptămânală indică o zi, de ex. Fri 17:00'
    'managed.job_first_time'             = 'Sarcina {0} rulează la {1}: prima dată atunci.'
    'managed.event_none'                 = 'un script de eveniment își numește evenimentul într-o linie "# wmanager-event: network" (network, wake, lock, unlock sau un jurnal și un ID de eveniment)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' nu este network, wake, lock, unlock și nici un jurnal și un ID de eveniment ca System 7040 [sursă]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' apare de două ori'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' nu este un număr de minute de la 0 la 1440'
    'managed.event_gap_twice'            = 'mai mult de o linie wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent nu este instalat.'
    'managed.agent_refused'              = 'wmanager-agent a refuzat copia stării: {0}'
    'managed.agent_no_state'             = 'Nicio stare verificată de wmanager-agent: {0}'
    'managed.agent_state'                = 'Starea {0} a companiei (lista administratorilor {1}), așa cum a verificat-o wmanager-agent: {2} fișiere.'
    'managed.agent_no_copy'              = 'Nicio stare a companiei verificată de wmanager-agent: nu rulează nimic din ea.'
    'managed.agent_waiting'              = 'wmanager-agent nu a aplicat încă nicio stare a companiei (calculatorul tocmai a fost înscris sau starea nu îl numește încă): nimic de rulat.'
    'managed.inventory_failed'           = 'Inventarul nu a putut citi {0}: {1}'
    'managed.agent_settings'             = 'Se folosesc setările stării {0} a companiei.'
    'managed.agent_settings_none'        = 'Încă nicio stare a companiei: se folosesc valorile implicite până vine una.'
    'managed.agent_settings_last'        = 'Copia wmanager-agent nu are acum o stare: se folosesc setările ultimei stări aplicate.'
    'managed.agent_source_password'      = 'Sursa de pachete {0} numește pentru parola ei secretul {1}, care nu e aici acum (provizionarea nu rulează ca SYSTEM, căruia îi aparțin valorile, sau agentul nu îl are): sursa rămâne cum e până la o rulare care îl are.'
    'managed.agent_secrets_problem'      = 'wmanager-agent nu poate da aici valorile secretelor ({0}): sunt ale lui SYSTEM, pentru rulările programate ale wmanager. Aici un script care declară unul nu rulează, iar o sursă de pachete a cărei parolă e unul rămâne cum e.'
    'managed.computer_groups'            = 'Grupurile computerului {0}: {1}.'
    'managed.computer_no_groups'         = 'Computerul {0} nu aparține niciunui grup (doar lista comună).'
    'managed.group_no_files'             = 'Grupul {0} nu are fișiere în starea companiei.'

    'managed.scripts_section'            = '--- Scripturile grupurilor ---'
    'managed.no_scripts'                 = 'Niciun script pentru grupurile acestui computer.'
    'managed.script_unchanged'           = '{0}: nemodificat.'
    'managed.script_starting'            = '{0}: pornește.'
    'managed.retry_next_update'          = 'se va reîncerca la următoarea actualizare'
    'managed.retry_after_hours'          = 'se va reîncerca peste {0} h sau după modificarea scriptului'
    'managed.script_timeout'             = '{0}: timpul a expirat ({1} min), oprit; {2}.'
    'managed.output_reader_failed'       = 'Cititorul ieșirii scripturilor nu a putut fi compilat ({0}): ieșirea lor este citită până la capăt, ca înainte, deci un script care lasă un program pornit nu dă niciuna.'
    'managed.script_exit_code'           = '{0}: s-a încheiat cu codul de ieșire {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: gata, este necesară o repornire.'
    'managed.script_done'                = '{0}: gata.'
    'managed.script_not_now'             = '{0}: nu acum (încă nimic de făcut pe acest calculator); se încearcă din nou la următoarea rulare.'
    'managed.scripts_state_failed'       = 'Nu se poate salva starea scripturilor: {0}'

    'managed.jobs_state_failed'          = 'Nu se poate salva starea lucrărilor: {0}'
    'managed.job_starting'               = 'Lucrarea {0} ({1}): pornește.'
    'managed.job_timeout'                = 'Lucrarea {0}: timpul a expirat ({1} min), oprită.'
    'managed.job_exit_code'              = 'Lucrarea {0}: s-a încheiat cu codul de ieșire {1}.'
    'managed.job_done'                   = 'Lucrarea {0}: gata.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' nu este un nume de secret (litere, cifre și _, începând cu o literă, cel mult 64)'
    'managed.secret_missing'             = 'configurația acestui computer nu are secretul {0} (Secrets în provision.config.psd1)'
    'managed.script_not_run'             = '{0}: nu a rulat: {1}; {2}.'
    'managed.job_not_run'                = 'Lucrarea {0}: nu a rulat: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' nu este nici user, nici system'
    'managed.run_as_twice'               = 'wmanager-run-as apare de mai multe ori'
    'managed.sessions_failed'            = 'Utilizatorii conectați nu pot fi citiți, așa că scripturile și lucrările care rulează ca utilizator așteaptă: {0}'
    'profiles.removed'                       = 'Profilul {0} {1} a fost eliminat: scriptul său {2} nu mai este al acestui calculator.'
    'profiles.remove_failed'                 = 'Profilul {0} {1} nu a fost eliminat ({2}); următoarea rulare încearcă din nou.'
    'profiles.read_failed'                   = 'Înregistrarea profilurilor de rețea create de wmanager nu se citește ({0}); acum nu se elimină niciunul.'
    'profiles.kept'                          = 'Profilul {0} {1} rămâne: scriptul său {2} nu mai este al acestui calculator, dar îl are alt script.'
    'profiles.repaired'                      = '{0} a fost reparat: o actualizare îl oprise sau îl dezactivase.'
    'profiles.repair_failed'                 = '{0} nu a putut fi reparat ({1}); următoarea rulare încearcă din nou.'
}
