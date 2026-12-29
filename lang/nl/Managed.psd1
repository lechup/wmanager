# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Dutch).
@{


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


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent is niet geïnstalleerd.'
    'managed.agent_refused'              = 'wmanager-agent heeft de kopie van de staat geweigerd: {0}'
    'managed.agent_no_state'             = 'Geen staat die wmanager-agent heeft gecontroleerd: {0}'
    'managed.agent_state'                = 'Staat {0} van het bedrijf (beheerderslijst {1}), zoals wmanager-agent die heeft gecontroleerd: {2} bestanden.'
    'managed.agent_no_copy'              = 'Geen staat van het bedrijf die wmanager-agent heeft gecontroleerd: er draait niets van.'
    'managed.agent_waiting'              = 'wmanager-agent heeft nog geen staat van het bedrijf toegepast (de computer is net ingeschreven, of de staat noemt hem nog niet): niets uit te voeren.'
    'managed.inventory_failed'           = 'De inventaris kon {0} niet lezen: {1}'
    'managed.agent_settings'             = 'De instellingen van staat {0} van het bedrijf worden gebruikt.'
    'managed.agent_settings_none'        = 'Nog geen staat van het bedrijf: de standaardwaarden worden gebruikt tot er een komt.'
    'managed.agent_settings_last'        = 'De kopie van wmanager-agent heeft nu geen staat: de instellingen van de laatst toegepaste staat worden gebruikt.'
    'managed.agent_source_password'      = 'De pakketbron {0} noemt voor haar wachtwoord het geheim {1}, dat hier nu niet is (de inrichting draait niet als SYSTEM, van wie de waarden zijn, of de agent heeft het niet): de bron blijft zoals hij is tot een run die het heeft.'
    'managed.agent_secrets_problem'      = 'wmanager-agent kan de waarden van de geheimen hier niet geven ({0}): ze zijn van SYSTEM, voor de geplande runs van wmanager. Hier draait een script dat er een declareert niet, en een pakketbron waarvan het wachtwoord er een is, blijft zoals hij is.'
    'managed.computer_groups'            = 'Groepen van computer {0}: {1}.'
    'managed.computer_no_groups'         = 'Computer {0} hoort bij geen enkele groep (alleen de gemeenschappelijke lijst).'
    'managed.group_no_files'             = 'Groep {0} heeft geen bestanden in de staat van het bedrijf.'

    'managed.scripts_section'            = '--- Groepsscripts ---'
    'managed.no_scripts'                 = 'Geen scripts voor de groepen van deze computer.'
    'managed.script_unchanged'           = '{0}: ongewijzigd.'
    'managed.script_starting'            = '{0}: wordt gestart.'
    'managed.retry_next_update'          = 'nieuwe poging bij de volgende update'
    'managed.retry_after_hours'          = 'nieuwe poging over {0} uur of na een wijziging van het script'
    'managed.script_timeout'             = '{0}: time-out ({1} min), gestopt; {2}.'
    'managed.output_reader_failed'       = 'De lezer van de uitvoer van de scripts kon niet worden gecompileerd ({0}): hun uitvoer wordt zoals vroeger tot het einde gelezen, dus een script dat een programma laat draaien geeft er geen.'
    'managed.script_exit_code'           = '{0}: beëindigd met afsluitcode {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: voltooid, opnieuw opstarten is vereist.'
    'managed.script_done'                = '{0}: voltooid.'
    'managed.script_not_now'             = '{0}: nu niet (nog niets te doen op deze computer); opnieuw bij de volgende uitvoering.'
    'managed.scripts_state_failed'       = 'Kan de status van de scripts niet opslaan: {0}'

    'managed.jobs_state_failed'          = 'Kan de status van de opdrachten niet opslaan: {0}'
    'managed.job_starting'               = 'Opdracht {0} ({1}): wordt gestart.'
    'managed.job_timeout'                = 'Opdracht {0}: time-out ({1} min), gestopt.'
    'managed.job_exit_code'              = 'Opdracht {0}: beëindigd met afsluitcode {1}.'
    'managed.job_done'                   = 'Opdracht {0}: voltooid.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' is geen naam van een geheim (letters, cijfers en _, beginnend met een letter, hoogstens 64)'
    'managed.secret_missing'             = 'de configuratie van deze computer heeft geen geheim {0} (Secrets in provision.config.psd1)'
    'managed.script_not_run'             = '{0}: niet uitgevoerd: {1}; {2}.'
    'managed.job_not_run'                = 'Opdracht {0}: niet uitgevoerd: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' is geen user of system'
    'managed.run_as_twice'               = 'wmanager-run-as komt meer dan eens voor'
    'managed.sessions_failed'            = 'De aangemelde gebruikers kunnen niet worden gelezen, dus de scripts en opdrachten die als gebruiker draaien wachten: {0}'
    'profiles.removed'                       = 'Het {0}-profiel {1} is verwijderd: zijn script {2} hoort niet meer bij deze computer.'
    'profiles.remove_failed'                 = 'Het {0}-profiel {1} is niet verwijderd ({2}); de volgende run probeert het opnieuw.'
    'profiles.read_failed'                   = 'De registratie van de netwerkprofielen die wmanager maakte is niet leesbaar ({0}); er wordt nu niets verwijderd.'
    'profiles.kept'                          = 'Het {0}-profiel {1} blijft: zijn script {2} hoort niet meer bij deze computer, maar een ander script heeft het.'
    'profiles.repaired'                      = '{0} is hersteld: een update had hem gestopt of uitgeschakeld.'
    'profiles.repair_failed'                 = '{0} kon niet worden hersteld ({1}); de volgende run probeert het opnieuw.'
}
