# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Portuguese).
@{


    'managed.common_list'                = 'lista comum'
    'managed.package_group_replaces'     = 'Pacote {0}: a entrada do grupo {1} substitui a entrada da lista comum.'
    'managed.package_conflict'           = 'O pacote {0} está descrito de forma diferente em ''{1}'' e ''{2}''; a usar a entrada de ''{1}''.'
    'managed.unknown_period'             = 'frequência desconhecida ''{0}'''
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' não é uma hora como 18:00, Mon-Fri 18:00 ou Mon,Wed 07:30 (nomes dos dias em inglês)'
    'managed.at_twice'                   = 'mais de uma linha wmanager-at'
    'managed.at_hourly'                  = 'uma tarefa horária corre a cada hora: wmanager-at é para tarefas diárias e semanais'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': uma tarefa semanal indica um dia, p. ex. Fri 17:00'
    'managed.job_first_time'             = 'A tarefa {0} corre às {1}: a primeira vez nessa altura.'
    'managed.event_none'                 = 'um script de evento indica o seu evento numa linha "# wmanager-event: network" (network, wake, lock, unlock, ou um registo e um ID de evento)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' não é network, wake, lock, unlock nem um registo e um ID de evento como System 7040 [origem]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' aparece duas vezes'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' não é um número de minutos de 0 a 1440'
    'managed.event_gap_twice'            = 'mais de uma linha wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'O wmanager-agent não está instalado.'
    'managed.agent_refused'              = 'O wmanager-agent recusou a cópia do estado: {0}'
    'managed.agent_no_state'             = 'Nenhum estado verificado pelo wmanager-agent: {0}'
    'managed.agent_state'                = 'Estado {0} da empresa (lista de administradores {1}), tal como o wmanager-agent o verificou: {2} ficheiros.'
    'managed.agent_no_copy'              = 'Nenhum estado da empresa verificado pelo wmanager-agent: nada dele é executado.'
    'managed.agent_waiting'              = 'O wmanager-agent ainda não aplicou nenhum estado da empresa (o computador acabou de ser inscrito, ou o estado ainda não o indica): nada a executar.'
    'managed.inventory_failed'           = 'O inventário não conseguiu ler {0}: {1}'
    'managed.agent_settings'             = 'São usadas as definições do estado {0} da empresa.'
    'managed.agent_settings_none'        = 'Ainda não há estado da empresa: usam-se os valores predefinidos até chegar um.'
    'managed.agent_settings_last'        = 'A cópia do wmanager-agent não tem estado agora: usam-se as definições do último estado aplicado.'
    'managed.agent_source_password'      = 'A origem de pacotes {0} indica para a palavra-passe o segredo {1}, que agora não está aqui (o aprovisionamento não corre como SYSTEM, a quem pertencem os valores, ou o agente não o tem): a origem fica como está até uma execução que o tenha.'
    'managed.agent_secrets_problem'      = 'O wmanager-agent não pode dar aqui os valores dos segredos ({0}): pertencem ao SYSTEM, para as execuções agendadas do wmanager. Aqui um script que declara um não corre, e uma origem de pacotes cuja palavra-passe é um fica como está.'
    'managed.computer_groups'            = 'Grupos do computador {0}: {1}.'
    'managed.computer_no_groups'         = 'O computador {0} não pertence a nenhum grupo (só a lista comum).'
    'managed.group_no_files'             = 'O grupo {0} não tem ficheiros no estado da empresa.'

    'managed.scripts_section'            = '--- Scripts de grupo ---'
    'managed.no_scripts'                 = 'Nenhum script para os grupos deste computador.'
    'managed.script_unchanged'           = '{0}: sem alterações.'
    'managed.script_starting'            = '{0}: a iniciar.'
    'managed.retry_next_update'          = 'nova tentativa na próxima atualização'
    'managed.retry_after_hours'          = 'nova tentativa dentro de {0} h ou depois de o script mudar'
    'managed.script_timeout'             = '{0}: tempo esgotado ({1} min), interrompido; {2}.'
    'managed.script_exit_code'           = '{0}: terminou com o código de saída {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: concluído, é necessário um reinício.'
    'managed.script_done'                = '{0}: concluído.'
    'managed.scripts_state_failed'       = 'Não é possível guardar o estado dos scripts: {0}'

    'managed.jobs_state_failed'          = 'Não é possível guardar o estado dos trabalhos: {0}'
    'managed.job_starting'               = 'Trabalho {0} ({1}): a iniciar.'
    'managed.job_timeout'                = 'Trabalho {0}: tempo esgotado ({1} min), interrompido.'
    'managed.job_exit_code'              = 'Trabalho {0}: terminou com o código de saída {1}.'
    'managed.job_done'                   = 'Trabalho {0}: concluído.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' não é um nome de segredo (letras, dígitos e _, começando por uma letra, no máximo 64)'
    'managed.secret_missing'             = 'a configuração deste computador não tem o segredo {0} (Secrets em provision.config.psd1)'
    'managed.script_not_run'             = '{0}: não executado: {1}; {2}.'
    'managed.job_not_run'                = 'Trabalho {0}: não executado: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' não é user nem system'
    'managed.run_as_twice'               = 'wmanager-run-as aparece mais de uma vez'
    'managed.sessions_failed'            = 'Não é possível ler os utilizadores com sessão iniciada, por isso os scripts e trabalhos que correm como utilizador aguardam: {0}'
    'profiles.removed'                       = 'Removido o perfil {0} {1}: o seu script {2} já não é deste computador.'
    'profiles.remove_failed'                 = 'O perfil {0} {1} não foi removido ({2}); a próxima execução tenta de novo.'
    'profiles.read_failed'                   = 'O registo dos perfis de rede criados pelo wmanager não se lê ({0}); agora nenhum é removido.'
}
