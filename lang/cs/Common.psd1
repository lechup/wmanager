# Messages of lib\Common.ps1 and the shared answers and step names (Czech).
@{
    'common.yes_words'              = 'a|ano'
    'common.no_words'               = 'n|ne'
    'common.hint_default_no'        = '[a/N]'
    'common.hint_default_yes'       = '[A/n]'

    'step.chocolatey'               = 'Chocolatey'
    'step.debloat'                  = 'Pročištění systému'
    'step.default_browser'          = 'Výchozí prohlížeč'
    'step.schedule'                 = 'Plánovač úloh'
    'step.group_jobs'               = 'Úkoly skupin'
    'step.jobs_times'               = 'Časy úloh'
    'step.event_tasks'              = 'Úlohy skriptů událostí'
    'step.inventory'                = 'Inventář'
    'step.audit'                    = 'Audit zabezpečení'
    'step.employees'                 = 'Účty zaměstnanců'
    'action.restart_message'        = 'wmanager: tento počítač se za {0} minut restartuje. Uložte si práci.'
    'step.packages'                 = 'Balíčky'
    'step.privacy'                  = 'Ochrana osobních údajů'
    'step.group_scripts'            = 'Skripty skupin'
    'step.notify_settings'          = 'Nastavení oznámení'

    'common.step_failed'            = "Krok '{0}' přerušen: {1}"
    'common.registry_hive_unsupported' = 'Nepodporovaný podregistr: {0}'
    'common.journal_not_saved'      = 'Deník změn: stav {0} nebyl uložen (obnovení ho nevrátí): {1}'
    'common.registry_set_failed'    = 'Nepodařilo se nastavit {0} : {1}'
    'common.profile_hive_load_failed' = 'Nelze načíst registr profilu {0}'
    'common.profile_error'          = 'Chyba u profilu {0}: {1}'
    'common.profile_hive_unload_failed' = 'Nepodařilo se uvolnit registr profilu {0} (HKU\{1}); pomůže restart počítače.'
    'common.root_is_link'           = 'je odkaz'
    'common.root_not_folder'        = 'není složka'
    'common.root_foreign_owner'     = 'má cizího vlastníka ({0})'
    'common.root_moved_aside'       = '{0} {1}; přesune se do {2} a vytvoří se znovu.'
    'common.root_moved_backups'     = 'Zálohy a deník změn zůstaly v {0}\state\backup a nebudou použity; Restore-Backup.ps1 nevrátí změny dřívějších běhů.'
    'common.icacls_setowner_failed' = 'icacls /setowner vrátil {0} pro {1}'
    'common.acl_failed'             = 'Nepodařilo se nastavit oprávnění {0} : {1}'
    'common.icacls_reset_failed'    = 'icacls /reset vrátil {0} pro {1}'
    'common.acl_extra_access'       = 'přístup mají i další: {0}'
    'common.secure_failed'          = 'Nepodařilo se zabezpečit {0} : {1}'
    'common.answer_yes_no'        = 'Odpovězte a nebo n.'
    'common.unknown_language'     = 'Neznámý jazyk ''{0}''; používá se {1}. K dispozici: {2}.'
    'common.timed_out'            = 'žádný výsledek po {0} s; čekání ukončeno'


    # Accounts: a separate administrator, the person signed in a standard user (lib\Accounts.ps1)
    'step.accounts'                              = 'Účty'
    'step.windows_updates'                   = 'Aktualizace Windows'
}
