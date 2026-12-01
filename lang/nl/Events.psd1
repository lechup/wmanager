# Meldingen van de gebeurtenisscripts (Invoke-Event.ps1, lib\Managed.ps1).
@{
    'events.starting'          = '{0} ({1}): wordt gestart.'
    'events.script_done'       = '{0}: klaar.'
    'events.script_exit_code'  = '{0}: geëindigd met afsluitcode {1}.'
    'events.script_timeout'    = '{0}: tijdslimiet ({1} min) overschreden, gestopt.'
    'events.script_not_run'    = '{0}: niet uitgevoerd: {1}.'
    'events.script_restart'    = '{0}: klaar; het vraagt een herstart, die bij een gebeurtenis niet gebeurt.'
    'events.run_failed'        = 'Het gebeurtenisscript {0} is gestopt: {1}'
    'events.no_copy'           = 'Geen staat van het bedrijf van wmanager-agent: het gebeurtenisscript {0} is niet uitgevoerd.'
    'events.busy'              = 'Het gebeurtenisscript {0} is niet uitgevoerd: een ander liep na {1} min nog.'
    'events.not_here'          = '{0}: geen gebeurtenisscript van deze computer meer; de volgende uurlijkse run verwijdert zijn taken.'
    'events.changed'           = '{0}: zijn gebeurtenissen zijn gewijzigd; de volgende uurlijkse run maakt zijn taken opnieuw.'
}
