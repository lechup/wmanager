# Messages of lib\Common.ps1 and the shared answers and step names (English: complete, the fallback).
@{
    'common.yes_words'              = 'y|yes'
    'common.no_words'               = 'n|no'
    'common.hint_default_no'        = '[y/N]'
    'common.hint_default_yes'       = '[Y/n]'

    'step.chocolatey'               = 'Chocolatey'
    'step.debloat'                  = 'Debloat'
    'step.default_browser'          = 'Default browser'
    'step.schedule'                 = 'Task Scheduler'
    'step.group_jobs'               = 'Group jobs'
    'step.jobs_times'               = 'Times of the jobs'
    'step.event_tasks'              = 'Event script tasks'
    'step.inventory'                = 'Inventory'
    'step.audit'                    = 'Security audit'
    'step.employees'                 = 'Employees'' accounts'
    'action.restart_message'        = 'wmanager: this computer restarts in {0} minutes. Save your work.'
    'step.packages'                 = 'Packages'
    'step.privacy'                  = 'Privacy'
    'step.group_scripts'            = 'Group scripts'
    'step.notify_settings'          = 'Notification settings'

    'common.step_failed'            = "Step '{0}' stopped: {1}"
    'common.registry_hive_unsupported' = 'Unsupported registry hive: {0}'
    'common.journal_not_saved'      = 'Undo journal: the state of {0} was not saved (restore will not undo it): {1}'
    'common.registry_set_failed'    = 'Could not set {0} : {1}'
    'common.profile_hive_load_failed' = 'Cannot load the registry of profile {0}'
    'common.profile_error'          = 'Error with profile {0}: {1}'
    'common.profile_hive_unload_failed' = 'Could not unload the registry of profile {0} (HKU\{1}); restarting the computer will help.'
    'common.root_is_link'           = 'is a link'
    'common.root_not_folder'        = 'is not a folder'
    'common.root_foreign_owner'     = 'has a foreign owner ({0})'
    'common.root_moved_aside'       = '{0} {1}; moving it to {2} and starting anew.'
    'common.root_moved_backups'     = 'Backups and the undo journal stayed in {0}\state\backup and will not be used; Restore-Backup.ps1 will not undo earlier runs.'
    'common.icacls_setowner_failed' = 'icacls /setowner returned {0} for {1}'
    'common.acl_failed'             = 'Could not set the permissions of {0} : {1}'
    'common.icacls_reset_failed'    = 'icacls /reset returned {0} for {1}'
    'common.acl_extra_access'       = 'others have access too: {0}'
    'common.secure_failed'          = 'Could not secure {0} : {1}'
    'common.answer_yes_no'        = 'Answer y or n.'
    'common.unknown_language'     = 'Unknown language ''{0}''; using {1}. Available: {2}.'
    'common.timed_out'            = 'no result after {0} s; stopped waiting'


    # Accounts: a separate administrator, the person signed in a standard user (lib\Accounts.ps1)
    'step.accounts'                              = 'Accounts'
    'step.windows_updates'                   = 'Windows'' updates'
}
