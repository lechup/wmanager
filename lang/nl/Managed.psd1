# Messages of lib\Managed.ps1: the management source, group scripts and jobs (Dutch).
@{
    'managed.manifest_no_source_id'      = 'manifest: bron-ID (SourceId) ontbreekt of is ongeldig'
    'managed.manifest_other_source'      = 'manifest hoort bij een andere bron ({0}), niet bij {1} uit de configuratie'
    'managed.manifest_no_serial'         = 'manifest: volgnummer (Serial) ontbreekt of is ongeldig'
    'managed.manifest_no_files'          = 'manifest: geen bestandslijst (Files)'
    'managed.manifest_bad_path'          = "manifest: pad niet toegestaan '{0}'"
    'managed.manifest_lists_itself'      = 'manifest: het mag zichzelf niet vermelden'
    'managed.manifest_bad_hash'          = "manifest: ongeldige SHA256-hash voor '{0}'"
    'managed.manifest_duplicate_path'    = "manifest: pad '{0}' komt twee keer voor"

    'managed.groups_unknown_key'         = "groups.psd1: onbekende sleutel '{0}' (toegestaan: Default, Computers)"
    'managed.groups_computers_not_table' = "groups.psd1: Computers moet een tabel zijn @{{ 'NAAM' = @('groep') }}"
    'managed.groups_empty_computer'      = 'groups.psd1: lege computernaam'
    'managed.groups_bad_group'           = "groups.psd1: ongeldige groepsnaam '{0}'"

    'managed.common_list'                = 'gemeenschappelijke lijst'
    'managed.package_group_replaces'     = 'Pakket {0}: de vermelding van groep {1} vervangt de vermelding van de gemeenschappelijke lijst.'
    'managed.package_conflict'           = "Pakket {0} is verschillend beschreven in '{1}' en '{2}'; de vermelding uit '{1}' wordt gebruikt."
    'managed.unknown_period'             = "onbekende frequentie '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' is geen tijd zoals 18:00, Mon-Fri 18:00 of Mon,Wed 07:30 (Engelse dagnamen)'
    'managed.at_twice'                   = 'meer dan één wmanager-at-regel'
    'managed.at_hourly'                  = 'een uurlijkse taak loopt elk uur: wmanager-at is voor dagelijkse en wekelijkse taken'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': een wekelijkse taak noemt één dag, bijv. Fri 17:00'
    'managed.job_first_time'             = 'Taak {0} loopt om {1}: de eerste keer dan.'
    'managed.event_none'                 = 'een gebeurtenisscript noemt zijn gebeurtenis in een regel "# wmanager-event: network" (network, wake, lock, unlock, of een logboek en een gebeurtenis-id)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' is geen network, wake, lock, unlock en ook geen logboek en gebeurtenis-id zoals System 7040 [bron]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' staat er twee keer'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' is geen aantal minuten van 0 tot 1440'
    'managed.event_gap_twice'            = 'meer dan één wmanager-event-gap-regel'

    'managed.cert_missing'               = 'Ondertekeningscertificaat niet gevonden: {0}'
    'managed.cert_private_key'           = '{0} bevat een persoonlijke sleutel; alleen de openbare .cer gaat naar de computers'
    'managed.cert_is_ca'                 = '{0} is een certificaat van een certificeringsinstantie (CA); wmanager voegt het niet toe aan de vertrouwde certificaten'
    'managed.cert_not_code_signing'      = '{0} is geen certificaat voor ondertekening van code (geen Code Signing-gebruik)'
    'managed.cert_expired'               = 'Het ondertekeningscertificaat is verlopen op {0}; alleen handtekeningen met een tijdstempel werken nog.'
    'managed.cert_expiring'              = 'Het ondertekeningscertificaat verloopt op {0}; bereid een nieuw certificaat voor.'
    'managed.cert_previous_removed'      = 'Het vorige ondertekeningscertificaat van wmanager is verwijderd uit de vertrouwde basiscertificeringsinstanties ({0}).'
    'managed.cert_added'                 = "Het ondertekeningscertificaat van wmanager is toegevoegd aan de vertrouwde basiscertificeringsinstanties van de computer ({0})."
    'managed.signature_invalid'          = 'ongeldige handtekening van het manifest ({0}): {1}'
    'managed.signature_other_cert'       = 'manifest ondertekend met een ander certificaat ({0}) dan dat uit de configuratie ({1})'

    'managed.saved_copy_invalid'         = 'De opgeslagen kopie van de beheerbron is ongeldig: {0}'
    'managed.file_error'                 = '{0}: {1}'
    'managed.source_unreachable'         = 'Beheerbron onbereikbaar ({0}): {1}'
    'managed.manifest_older'             = 'manifest {0} is ouder dan het eerder geaccepteerde {1}'
    'managed.manifest_same_serial'       = 'manifest heeft hetzelfde nummer {0} als het eerder geaccepteerde, maar andere bestanden'
    'managed.source_unchanged'           = 'Beheerbron ongewijzigd (manifest {0}).'
    'managed.download_failed'            = 'kan {0} niet downloaden: {1}'
    'managed.hash_mismatch'              = '{0} heeft een andere SHA256-hash dan in het manifest (het bestand is gewijzigd of nog niet gepubliceerd)'
    'managed.swap_failed'                = 'kan {0} niet vervangen (gebruikt een programma bestanden uit deze map?): {1}'
    'managed.manifest_accepted'          = 'Beheerbron: manifest {0} geaccepteerd ({1} bestanden).'

    'managed.no_source'                  = 'Geen Management.Source in de configuratie.'
    'managed.new_version_rejected'       = 'Nieuwe versie van de beheerbron geweigerd: {0}'
    'managed.agent_refused'              = 'wmanager-agent heeft de kopie van de staat geweigerd: {0}'
    'managed.agent_no_state'             = 'Geen staat die wmanager-agent heeft gecontroleerd: {0}'
    'managed.agent_state'                = 'Staat {0} van het bedrijf (beheerderslijst {1}), zoals wmanager-agent die heeft gecontroleerd: {2} bestanden.'
    'managed.agent_no_copy'              = 'Geen staat van het bedrijf die wmanager-agent heeft gecontroleerd: er draait niets van.'
    'managed.agent_waiting'              = 'wmanager-agent heeft nog geen staat van het bedrijf toegepast (de computer is net ingeschreven, of de staat noemt hem nog niet): niets uit te voeren.'
    'managed.agent_settings'             = 'De instellingen van staat {0} van het bedrijf worden gebruikt, niet die van de configuratie.'
    'managed.agent_settings_none'        = 'Nog geen staat van het bedrijf: de instellingen van de configuratie worden gebruikt tot er een komt.'
    'managed.agent_settings_last'        = 'De kopie van wmanager-agent heeft nu geen staat: de instellingen van de laatst toegepaste staat worden gebruikt.'
    'managed.agent_source_password'      = 'De pakketbron {0} noemt voor haar wachtwoord het geheim {1}, dat deze computer niet heeft: de bron wordt zonder ingesteld.'
    'managed.no_verified_copy'           = 'Geen geverifieerde versie van de beheerbron (downloaden is mislukt en er is geen kopie).'
    'managed.using_last_copy'            = 'De laatste geverifieerde kopie van de beheerbron wordt gebruikt (manifest {0}).'
    'managed.computer_groups'            = 'Groepen van computer {0}: {1}.'
    'managed.computer_no_groups'         = 'Computer {0} hoort bij geen enkele groep (alleen de gemeenschappelijke lijst).'
    'managed.group_no_files'             = 'Groep {0} heeft geen bestanden in de beheerbron.'
    'managed.source_info'                = 'Beheerbron: {0} ({1}), certificaat {2} ({3}).'

    'managed.scripts_section'            = '--- Groepsscripts ---'
    'managed.no_scripts'                 = 'Geen scripts voor de groepen van deze computer.'
    'managed.script_unchanged'           = '{0}: ongewijzigd.'
    'managed.script_starting'            = '{0}: wordt gestart.'
    'managed.retry_next_update'          = 'nieuwe poging bij de volgende update'
    'managed.retry_after_hours'          = 'nieuwe poging over {0} uur of na een wijziging van het script'
    'managed.script_timeout'             = '{0}: time-out ({1} min), gestopt; {2}.'
    'managed.script_exit_code'           = '{0}: beëindigd met afsluitcode {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: voltooid, opnieuw opstarten is vereist.'
    'managed.script_done'                = '{0}: voltooid.'
    'managed.scripts_state_failed'       = 'Kan de status van de scripts niet opslaan: {0}'

    'managed.jobs_state_failed'          = 'Kan de status van de opdrachten niet opslaan: {0}'
    'managed.job_starting'               = 'Opdracht {0} ({1}): wordt gestart.'
    'managed.job_timeout'                = 'Opdracht {0}: time-out ({1} min), gestopt.'
    'managed.job_exit_code'              = 'Opdracht {0}: beëindigd met afsluitcode {1}.'
    'managed.job_done'                   = 'Opdracht {0}: voltooid.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)
    'managed.version_unknown_key'      = 'version.psd1: onbekende sleutel ''{0}'' (toegestaan: Version, Url, Sha256, Groups)'
    'managed.version_missing'          = 'version.psd1: {0} ontbreekt (een versie heeft Version, Url en Sha256 nodig)'
    'managed.version_bad_tag'          = 'version.psd1: {0} is geen wmanager-versie zoals v0.2.0: {1}'
    'managed.version_bad_url'          = 'version.psd1: {0} moet een https://-adres of een pad zijn (C:\..., \\server\share\...): {1}'
    'managed.version_bad_hash'         = 'version.psd1: {0} is geen SHA256 (64 hexadecimale cijfers)'
    'managed.version_bad_group'        = 'version.psd1: ongeldige groepsnaam in Groups: ''{0}'''
    'managed.version_groups_not_table' = 'version.psd1: Groups moet elke groep een eigen Version, Url en Sha256 geven'
    'managed.cert_next_added'            = 'De bron noemt zijn volgende ondertekeningscertificaat ({0}); dat wordt ook vertrouwd tot de bron erop overstapt.'
    'managed.cert_switched'              = 'De bron is ondertekend met het volgende certificaat {0}: dat is nu het certificaat van deze computer, in plaats van {1}.'
    'managed.cert_next_removed'          = 'De bron noemt het volgende ondertekeningscertificaat {0} niet meer; het wordt niet meer vertrouwd.'
    'managed.cert_next_invalid'          = 'Het volgende ondertekeningscertificaat van de bron is niet bruikbaar: {0}'
    'managed.cert_change_failed'         = 'Het ondertekeningscertificaat kon niet worden gewisseld: {0}. Deze run houdt het huidige; de volgende probeert het opnieuw.'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' is geen naam van een geheim (letters, cijfers en _, beginnend met een letter, hoogstens 64)'
    'managed.secrets_not_table'          = 'Secrets moet een tabel met namen en waarden zijn (zie provision.config.example.psd1)'
    'managed.secrets_bad_name'           = 'Secrets: ''{0}'' is geen naam van een geheim (letters, cijfers en _, beginnend met een letter, hoogstens 64)'
    'managed.secrets_bad_value'          = 'Secrets: de waarde van {0} moet tekst op één regel zijn'
    'managed.secret_missing'             = 'de configuratie van deze computer heeft geen geheim {0} (Secrets in provision.config.psd1)'
    'managed.script_not_run'             = '{0}: niet uitgevoerd: {1}; {2}.'
    'managed.job_not_run'                = 'Opdracht {0}: niet uitgevoerd: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' is geen user of system'
    'managed.run_as_twice'               = 'wmanager-run-as komt meer dan eens voor'
    'managed.sessions_failed'            = 'De aangemelde gebruikers kunnen niet worden gelezen, dus de scripts en opdrachten die als gebruiker draaien wachten: {0}'
}
