# Messages of lib\Managed.ps1 (the company's state, group scripts and jobs).
@{

    'managed.groups_unknown_key'         = "groups.psd1: unknown key '{0}' (allowed: Default, Computers)"
    'managed.groups_computers_not_table' = "groups.psd1: Computers must be a table @{{ 'NAME' = @('group') }}"
    'managed.groups_empty_computer'      = 'groups.psd1: empty computer name'
    'managed.groups_bad_group'           = "groups.psd1: invalid group name '{0}'"

    'managed.common_list'                = 'common list'
    'managed.package_group_replaces'     = 'Package {0}: the entry of group {1} replaces the entry of the common list.'
    'managed.package_conflict'           = "Package {0} is described differently in '{1}' and '{2}'; using the entry from '{1}'."
    'managed.unknown_period'             = "unknown frequency '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' is not a time like 18:00, Mon-Fri 18:00 or Mon,Wed 07:30 (English day names)'
    'managed.at_twice'                   = 'more than one wmanager-at line'
    'managed.at_hourly'                  = 'an hourly job runs every hour: wmanager-at is for daily and weekly jobs'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': a weekly job names one day, e.g. Fri 17:00'
    'managed.job_first_time'             = 'Job {0} runs at {1}: the first time then.'
    'managed.event_none'                 = 'an event script names its event in a line "# wmanager-event: network" (network, wake, lock, unlock, or a log and an event id)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' is neither network, wake, lock, unlock nor a log and an event id like System 7040 [source]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' is named twice'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' is not a number of minutes from 0 to 1440'
    'managed.event_gap_twice'            = 'more than one wmanager-event-gap line'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent is not installed.'
    'managed.agent_refused'              = 'wmanager-agent refused the copy of the state: {0}'
    'managed.agent_no_state'             = 'No state wmanager-agent verified: {0}'
    'managed.agent_state'                = 'State {0} of the company (admin list {1}), as wmanager-agent verified it: {2} files.'
    'managed.agent_no_copy'              = 'No state of the company that wmanager-agent verified: nothing of it runs.'
    'managed.agent_waiting'              = 'wmanager-agent has applied no state of the company yet (the computer was just enrolled, or the state doesn''t list it yet): nothing to run.'
    'managed.inventory_failed'           = 'The inventory couldn''t read {0}: {1}'
    'managed.agent_settings'             = 'The settings of the company''s state {0} are used.'
    'managed.agent_settings_none'        = 'No state of the company yet: the defaults are used until one comes.'
    'managed.agent_settings_last'        = 'wmanager-agent''s copy has no state now: the settings of the state applied last are used.'
    'managed.agent_source_password'      = 'The package source {0} names the secret {1} for its password, which isn''t here now (provisioning doesn''t run as SYSTEM, whose values they are; or the agent hasn''t it): the source is left as it is until a run that has it.'
    'managed.agent_secrets_problem'      = 'wmanager-agent can''t give the secrets'' values here ({0}): they are SYSTEM''s, for wmanager''s scheduled runs. Here a script that declares one doesn''t run, and a package source whose password is one is left as it is.'
    'managed.computer_groups'            = 'Groups of computer {0}: {1}.'
    'managed.computer_no_groups'         = 'Computer {0} belongs to no group (common list only).'
    'managed.group_no_files'             = 'Group {0} has no files in the company''s state.'

    'managed.scripts_section'            = '--- Group scripts ---'
    'managed.no_scripts'                 = 'No scripts for the groups of this computer.'
    'managed.script_unchanged'           = '{0}: unchanged.'
    'managed.script_starting'            = '{0}: starting.'
    'managed.retry_next_update'          = 'will retry at the next update'
    'managed.retry_after_hours'          = 'will retry in {0} h or after the script changes'
    'managed.script_timeout'             = '{0}: timed out ({1} min), stopped; {2}.'
    'managed.script_exit_code'           = '{0}: ended with exit code {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: done, a restart is needed.'
    'managed.script_done'                = '{0}: done.'
    'managed.scripts_state_failed'       = 'Cannot save the state of the scripts: {0}'

    'managed.jobs_state_failed'          = 'Cannot save the state of the jobs: {0}'
    'managed.job_starting'               = 'Job {0} ({1}): starting.'
    'managed.job_timeout'                = 'Job {0}: timed out ({1} min), stopped.'
    'managed.job_exit_code'              = 'Job {0}: ended with exit code {1}.'
    'managed.job_done'                   = 'Job {0}: done.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)
    'managed.version_unknown_key'      = 'version.psd1: unknown key ''{0}'' (allowed: Version, Url, Sha256, Groups)'
    'managed.version_missing'          = 'version.psd1: {0} is missing (a version needs Version, Url and Sha256)'
    'managed.version_bad_tag'          = 'version.psd1: {0} is not a wmanager release such as v0.2.0: {1}'
    'managed.version_bad_url'          = 'version.psd1: {0} must be an https:// address or a path (C:\..., \\server\share\...): {1}'
    'managed.version_bad_hash'         = 'version.psd1: {0} is not a SHA256 (64 hexadecimal digits)'
    'managed.version_bad_group'        = 'version.psd1: invalid group name in Groups: ''{0}'''
    'managed.version_groups_not_table' = 'version.psd1: Groups must give each group its own Version, Url and Sha256'

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' is not a secret''s name (letters, digits and _, starting with a letter, at most 64)'
    'managed.secret_missing'             = 'the configuration of this computer has no secret {0} (Secrets in provision.config.psd1)'
    'managed.script_not_run'             = '{0}: didn''t run: {1}; {2}.'
    'managed.job_not_run'                = 'Job {0}: didn''t run: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' is neither user nor system'
    'managed.run_as_twice'               = 'wmanager-run-as appears more than once'
    'managed.sessions_failed'            = 'The signed-in users can''t be read, so the scripts and jobs that run as the user wait: {0}'
}
