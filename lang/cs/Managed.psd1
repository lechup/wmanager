# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Czech).
@{

    'managed.groups_unknown_key'         = "groups.psd1: neznámý klíč '{0}' (povoleno: Default, Computers)"
    'managed.groups_computers_not_table' = "groups.psd1: Computers musí být tabulka @{{ 'NÁZEV' = @('skupina') }}"
    'managed.groups_empty_computer'      = 'groups.psd1: prázdný název počítače'
    'managed.groups_bad_group'           = "groups.psd1: neplatný název skupiny '{0}'"

    'managed.common_list'                = 'společný seznam'
    'managed.package_group_replaces'     = 'Balíček {0}: záznam skupiny {1} nahrazuje záznam ze společného seznamu.'
    'managed.package_conflict'           = "Balíček {0} je v '{1}' a '{2}' popsán odlišně; použije se záznam z '{1}'."
    'managed.unknown_period'             = "neznámá četnost '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' není čas jako 18:00, Mon-Fri 18:00 nebo Mon,Wed 07:30 (anglické názvy dnů)'
    'managed.at_twice'                   = 'více než jeden řádek wmanager-at'
    'managed.at_hourly'                  = 'hodinová úloha běží každou hodinu: wmanager-at je pro denní a týdenní úlohy'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': týdenní úloha uvádí jeden den, např. Fri 17:00'
    'managed.job_first_time'             = 'Úloha {0} běží v {1}: poprvé tehdy.'
    'managed.event_none'                 = 'skript události uvádí svou událost na řádku "# wmanager-event: network" (network, wake, lock, unlock nebo protokol a ID události)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' není network, wake, lock, unlock ani protokol a ID události jako System 7040 [zdroj]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' je uvedena dvakrát'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' není počet minut od 0 do 1440'
    'managed.event_gap_twice'            = 'více než jeden řádek wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent není nainstalován.'
    'managed.agent_refused'              = 'wmanager-agent odmítl kopii stavu: {0}'
    'managed.agent_no_state'             = 'Žádný stav ověřený wmanager-agentem: {0}'
    'managed.agent_state'                = 'Stav {0} firmy (seznam správců {1}), jak ho ověřil wmanager-agent: {2} souborů.'
    'managed.agent_no_copy'              = 'Žádný stav firmy ověřený wmanager-agentem: nic z něj se nespustí.'
    'managed.agent_waiting'              = 'wmanager-agent zatím nepoužil žádný stav firmy (počítač byl právě zaregistrován nebo ho stav ještě neuvádí): není co spouštět.'
    'managed.inventory_failed'           = 'Inventář nemohl přečíst {0}: {1}'
    'managed.agent_settings'             = 'Používá se nastavení stavu {0} firmy.'
    'managed.agent_settings_none'        = 'Zatím žádný stav firmy: dokud nějaký nepřijde, používají se výchozí hodnoty.'
    'managed.agent_settings_last'        = 'Kopie wmanager-agentu teď nemá stav: používá se nastavení naposledy použitého stavu.'
    'managed.agent_source_password'      = 'Zdroj balíčků {0} uvádí jako heslo tajný údaj {1}, který tu teď není (zřizování neběží jako SYSTEM, kterému hodnoty patří, nebo ho agent nemá): zdroj zůstane, jak je, do běhu, který ho má.'
    'managed.agent_secrets_problem'      = 'wmanager-agent tu nemůže předat hodnoty tajných údajů ({0}): patří SYSTEM, pro plánované běhy wmanageru. Tady se skript, který nějaký deklaruje, nespustí, a zdroj balíčků s takovým heslem zůstane, jak je.'
    'managed.computer_groups'            = 'Skupiny počítače {0}: {1}.'
    'managed.computer_no_groups'         = 'Počítač {0} nepatří do žádné skupiny (jen společný seznam).'
    'managed.group_no_files'             = 'Skupina {0} nemá ve stavu firmy žádné soubory.'

    'managed.scripts_section'            = '--- Skripty skupin ---'
    'managed.no_scripts'                 = 'Pro skupiny tohoto počítače nejsou žádné skripty.'
    'managed.script_unchanged'           = '{0}: beze změny.'
    'managed.script_starting'            = '{0}: spouští se.'
    'managed.retry_next_update'          = 'další pokus při příští aktualizaci'
    'managed.retry_after_hours'          = 'další pokus za {0} h nebo po změně skriptu'
    'managed.script_timeout'             = '{0}: vypršel časový limit ({1} min), zastaveno; {2}.'
    'managed.script_exit_code'           = '{0}: skončil s ukončovacím kódem {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: hotovo, je potřeba restart.'
    'managed.script_done'                = '{0}: hotovo.'
    'managed.scripts_state_failed'       = 'Nelze uložit stav skriptů: {0}'

    'managed.jobs_state_failed'          = 'Nelze uložit stav úkolů: {0}'
    'managed.job_starting'               = 'Úkol {0} ({1}): spouští se.'
    'managed.job_timeout'                = 'Úkol {0}: vypršel časový limit ({1} min), zastaven.'
    'managed.job_exit_code'              = 'Úkol {0}: skončil s ukončovacím kódem {1}.'
    'managed.job_done'                   = 'Úkol {0}: hotovo.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)
    'managed.version_unknown_key'      = 'version.psd1: neznámý klíč ''{0}'' (povoleno: Version, Url, Sha256, Groups)'
    'managed.version_missing'          = 'version.psd1: chybí {0} (verze potřebuje Version, Url a Sha256)'
    'managed.version_bad_tag'          = 'version.psd1: {0} není verze wmanager jako v0.2.0: {1}'
    'managed.version_bad_url'          = 'version.psd1: {0} musí být adresa https:// nebo cesta (C:\..., \\server\sdílení\...): {1}'
    'managed.version_bad_hash'         = 'version.psd1: {0} není SHA256 (64 šestnáctkových číslic)'
    'managed.version_bad_group'        = 'version.psd1: neplatný název skupiny v Groups: ''{0}'''
    'managed.version_groups_not_table' = 'version.psd1: Groups musí každé skupině dát vlastní Version, Url a Sha256'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' není název tajemství (písmena, číslice a _, na začátku písmeno, nejvýše 64)'
    'managed.secret_missing'             = 'konfigurace tohoto počítače nemá tajemství {0} (Secrets v provision.config.psd1)'
    'managed.script_not_run'             = '{0}: nespuštěn: {1}; {2}.'
    'managed.job_not_run'                = 'Úkol {0}: nespuštěn: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' není user ani system'
    'managed.run_as_twice'               = 'wmanager-run-as se vyskytuje víckrát'
    'managed.sessions_failed'            = 'Přihlášené uživatele nelze přečíst, takže skripty a úkoly spouštěné jako uživatel čekají: {0}'
}
