# Messages of lib\Managed.ps1: the management source, group scripts and jobs (Czech).
@{
    'managed.manifest_no_source_id'      = 'manifest: chybí nebo je neplatný identifikátor zdroje (SourceId)'
    'managed.manifest_other_source'      = 'manifest patří jinému zdroji ({0}), ne {1} z konfigurace'
    'managed.manifest_no_serial'         = 'manifest: chybí nebo je neplatné pořadové číslo (Serial)'
    'managed.manifest_no_files'          = 'manifest: chybí seznam souborů (Files)'
    'managed.manifest_bad_path'          = "manifest: nepovolená cesta '{0}'"
    'managed.manifest_lists_itself'      = 'manifest: nesmí uvádět sám sebe'
    'managed.manifest_bad_hash'          = "manifest: neplatný hash SHA256 pro '{0}'"
    'managed.manifest_duplicate_path'    = "manifest: cesta '{0}' se vyskytuje dvakrát"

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

    'managed.cert_missing'               = 'Podpisový certifikát nenalezen: {0}'
    'managed.cert_private_key'           = '{0} obsahuje privátní klíč; na počítače patří jen veřejný .cer'
    'managed.cert_is_ca'                 = '{0} je certifikát certifikační autority (CA); wmanager ho nepřidá mezi důvěryhodné'
    'managed.cert_not_code_signing'      = '{0} není certifikát pro podepisování kódu (chybí použití Code Signing)'
    'managed.cert_expired'               = 'Platnost podpisového certifikátu vypršela {0}; fungují už jen podpisy s časovým razítkem.'
    'managed.cert_expiring'              = 'Platnost podpisového certifikátu vyprší {0}; připravte nový.'
    'managed.cert_previous_removed'      = 'Předchozí podpisový certifikát wmanager odebrán z důvěryhodných kořenových certifikátů ({0}).'
    'managed.cert_added'                 = "Podpisový certifikát wmanager přidán do důvěryhodných kořenových certifikačních autorit počítače ({0})."
    'managed.signature_invalid'          = 'neplatný podpis manifestu ({0}): {1}'
    'managed.signature_other_cert'       = 'manifest je podepsán jiným certifikátem ({0}) než certifikátem z konfigurace ({1})'

    'managed.saved_copy_invalid'         = 'Uložená kopie zdroje správy je neplatná: {0}'
    'managed.file_error'                 = '{0}: {1}'
    'managed.source_unreachable'         = 'Zdroj správy je nedostupný ({0}): {1}'
    'managed.manifest_older'             = 'manifest {0} je starší než dříve přijatý {1}'
    'managed.manifest_same_serial'       = 'manifest má stejné číslo {0} jako dříve přijatý, ale jiné soubory'
    'managed.source_unchanged'           = 'Zdroj správy beze změny (manifest {0}).'
    'managed.download_failed'            = 'nepodařilo se stáhnout {0}: {1}'
    'managed.hash_mismatch'              = '{0} má jiný hash SHA256 než v manifestu (soubor byl změněn nebo ještě není publikován)'
    'managed.swap_failed'                = 'nelze nahradit {0} (nepoužívá nějaký program soubory z této složky?): {1}'
    'managed.manifest_accepted'          = 'Zdroj správy: přijat manifest {0} (souborů: {1}).'

    'managed.no_source'                  = 'V konfiguraci chybí Management.Source.'
    'managed.new_version_rejected'       = 'Nová verze ze zdroje správy odmítnuta: {0}'
    'managed.agent_refused'              = 'wmanager-agent odmítl kopii stavu: {0}'
    'managed.agent_no_state'             = 'Žádný stav ověřený wmanager-agentem: {0}'
    'managed.agent_state'                = 'Stav {0} firmy (seznam správců {1}), jak ho ověřil wmanager-agent: {2} souborů.'
    'managed.agent_no_copy'              = 'Žádný stav firmy ověřený wmanager-agentem: nic z něj se nespustí.'
    'managed.agent_waiting'              = 'wmanager-agent zatím nepoužil žádný stav firmy (počítač byl právě zaregistrován nebo ho stav ještě neuvádí): není co spouštět.'
    'managed.agent_settings'             = 'Používá se nastavení stavu {0} firmy, ne nastavení z konfigurace.'
    'managed.agent_settings_none'        = 'Zatím žádný stav firmy: dokud nějaký nepřijde, používá se nastavení z konfigurace.'
    'managed.agent_settings_last'        = 'Kopie wmanager-agentu teď nemá stav: používá se nastavení naposledy použitého stavu.'
    'managed.agent_source_password'      = 'Zdroj balíčků {0} uvádí jako heslo tajný údaj {1}, který tento počítač nemá: zdroj se nastaví bez něj.'
    'managed.no_verified_copy'           = 'Žádná ověřená verze zdroje správy (nepodařilo se ji stáhnout a kopie neexistuje).'
    'managed.using_last_copy'            = 'Použije se poslední ověřená kopie zdroje správy (manifest {0}).'
    'managed.computer_groups'            = 'Skupiny počítače {0}: {1}.'
    'managed.computer_no_groups'         = 'Počítač {0} nepatří do žádné skupiny (jen společný seznam).'
    'managed.group_no_files'             = 'Skupina {0} nemá ve zdroji správy žádné soubory.'
    'managed.source_info'                = 'Zdroj správy: {0} ({1}), certifikát {2} ({3}).'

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
    'managed.cert_next_added'            = 'Zdroj uvádí svůj příští podpisový certifikát ({0}); i jemu se důvěřuje, dokud zdroj na něj nepřejde.'
    'managed.cert_switched'              = 'Zdroj je podepsán příštím certifikátem {0}: nyní je to certifikát tohoto počítače, místo {1}.'
    'managed.cert_next_removed'          = 'Zdroj už neuvádí příští podpisový certifikát {0}; přestává být důvěryhodný.'
    'managed.cert_next_invalid'          = 'Příští podpisový certifikát zdroje nelze použít: {0}'
    'managed.cert_change_failed'         = 'Podpisový certifikát se nepodařilo vyměnit: {0}. Tento běh ponechává stávající; příští to zkusí znovu.'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' není název tajemství (písmena, číslice a _, na začátku písmeno, nejvýše 64)'
    'managed.secrets_not_table'          = 'Secrets musí být tabulka názvů a hodnot (viz provision.config.example.psd1)'
    'managed.secrets_bad_name'           = 'Secrets: ''{0}'' není název tajemství (písmena, číslice a _, na začátku písmeno, nejvýše 64)'
    'managed.secrets_bad_value'          = 'Secrets: hodnota {0} musí být text na jednom řádku'
    'managed.secret_missing'             = 'konfigurace tohoto počítače nemá tajemství {0} (Secrets v provision.config.psd1)'
    'managed.script_not_run'             = '{0}: nespuštěn: {1}; {2}.'
    'managed.job_not_run'                = 'Úkol {0}: nespuštěn: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' není user ani system'
    'managed.run_as_twice'               = 'wmanager-run-as se vyskytuje víckrát'
    'managed.sessions_failed'            = 'Přihlášené uživatele nelze přečíst, takže skripty a úkoly spouštěné jako uživatel čekají: {0}'
}
