# Messages of lib\Common.ps1 and the shared answers and step names (Dutch).
@{
    'common.yes_words'              = 'j|ja'
    'common.no_words'               = 'n|nee'
    'common.hint_default_no'        = '[j/N]'
    'common.hint_default_yes'       = '[J/n]'

    'step.chocolatey'               = 'Chocolatey'
    'step.debloat'                  = 'Opschonen'
    'step.default_browser'          = 'Standaardbrowser'
    'step.schedule'                 = 'Taakplanner'
    'step.group_jobs'               = 'Groepsopdrachten'
    'step.jobs_times'               = 'Tijden van de taken'
    'step.event_tasks'              = 'Taken van de gebeurtenisscripts'
    'step.inventory'                = 'Inventaris'
    'step.audit'                    = 'Beveiligingsaudit'
    'step.employees'                 = 'Accounts van medewerkers'
    'action.restart_message'        = 'wmanager: deze computer start over {0} minuten opnieuw op. Sla je werk op.'
    'step.packages'                 = 'Pakketten'
    'step.privacy'                  = 'Privacy'
    'step.group_scripts'            = 'Groepsscripts'
    'step.notify_settings'          = 'Instellingen voor meldingen'

    'common.step_failed'            = "Stap '{0}' gestopt: {1}"
    'common.registry_hive_unsupported' = 'Niet-ondersteunde registercomponent: {0}'
    'common.journal_not_saved'      = 'Wijzigingsjournaal: de status van {0} is niet opgeslagen (herstellen maakt dit niet ongedaan): {1}'
    'common.registry_set_failed'    = 'Kan {0} niet instellen: {1}'
    'common.profile_hive_load_failed' = 'Kan het register van profiel {0} niet laden'
    'common.profile_error'          = 'Fout bij profiel {0}: {1}'
    'common.profile_hive_unload_failed' = 'Kan het register van profiel {0} niet loskoppelen (HKU\{1}); opnieuw opstarten van de computer lost dit op.'
    'common.root_is_link'           = 'is een koppeling'
    'common.root_not_folder'        = 'is geen map'
    'common.root_foreign_owner'     = 'heeft een onverwachte eigenaar ({0})'
    'common.root_moved_aside'       = '{0} {1}; wordt verplaatst naar {2} en opnieuw aangemaakt.'
    'common.root_moved_backups'     = 'Back-ups en het wijzigingsjournaal zijn achtergebleven in {0}\state\backup en worden niet gebruikt; Restore-Backup.ps1 maakt eerdere uitvoeringen niet ongedaan.'
    'common.icacls_setowner_failed' = 'icacls /setowner retourneerde {0} voor {1}'
    'common.acl_failed'             = 'Kan de machtigingen van {0} niet instellen: {1}'
    'common.icacls_reset_failed'    = 'icacls /reset retourneerde {0} voor {1}'
    'common.acl_extra_access'       = 'ook anderen hebben toegang: {0}'
    'common.secure_failed'          = 'Kan {0} niet beveiligen: {1}'
    'common.answer_yes_no'        = 'Antwoord met j of n.'
    'common.unknown_language'     = 'Onbekende taal ''{0}''; {1} wordt gebruikt. Beschikbaar: {2}.'
    'common.timed_out'            = 'geen resultaat na {0} s; wachten gestopt'


    # Accounts: a separate administrator, the person signed in a standard user (lib\Accounts.ps1)
    'step.accounts'                              = 'Accounts'
    'step.windows_updates'                   = 'Windows-updates'
}
