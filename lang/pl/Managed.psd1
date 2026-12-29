# Messages of lib\Managed.ps1: the company's state, group scripts and jobs (Polish).
@{


    'managed.common_list'                = 'lista wspólna'
    'managed.package_group_replaces'     = 'Paczka {0}: wpis z grupy {1} zastępuje wpis z listy wspólnej.'
    'managed.package_conflict'           = "Paczka {0} jest różnie opisana w '{1}' i '{2}'; używam wpisu z '{1}'."
    'managed.unknown_period'             = "nieznana częstotliwość '{0}'"
    'managed.at_bad'                     = 'wmanager-at: ''{0}'' to nie godzina w rodzaju 18:00, Mon-Fri 18:00 albo Mon,Wed 07:30 (angielskie nazwy dni)'
    'managed.at_twice'                   = 'więcej niż jedna linia wmanager-at'
    'managed.at_hourly'                  = 'zadanie co godzinę działa co godzinę: wmanager-at jest dla zadań dziennych i tygodniowych'
    'managed.at_weekly_day'              = 'wmanager-at: ''{0}'': zadanie tygodniowe podaje jeden dzień, np. Fri 17:00'
    'managed.job_first_time'             = 'Zadanie {0} działa o {1}: pierwszy raz wtedy.'
    'managed.event_none'                 = 'skrypt zdarzenia podaje swoje zdarzenie w linii "# wmanager-event: network" (network, wake, lock, unlock albo dziennik i identyfikator zdarzenia)'
    'managed.event_bad'                  = 'wmanager-event: ''{0}'' to ani network, wake, lock, unlock, ani dziennik i identyfikator zdarzenia, np. System 7040 [źródło]'
    'managed.event_twice'                = 'wmanager-event: ''{0}'' podane dwa razy'
    'managed.event_gap_bad'              = 'wmanager-event-gap: ''{0}'' to nie liczba minut od 0 do 1440'
    'managed.event_gap_twice'            = 'więcej niż jedna linia wmanager-event-gap'


    'managed.file_error'                 = '{0}: {1}'

    'managed.no_source'                  = 'wmanager-agent nie jest zainstalowany.'
    'managed.agent_refused'              = 'wmanager-agent odrzucił kopię stanu: {0}'
    'managed.agent_no_state'             = 'Brak stanu sprawdzonego przez wmanager-agent: {0}'
    'managed.agent_state'                = 'Stan {0} firmy (lista administratorów {1}), jak sprawdził go wmanager-agent: {2} plików.'
    'managed.agent_no_copy'              = 'Brak stanu firmy sprawdzonego przez wmanager-agent: nic z niego nie zostanie uruchomione.'
    'managed.agent_waiting'              = 'wmanager-agent nie zastosował jeszcze żadnego stanu firmy (komputer dopiero dołączono albo stan jeszcze go nie wymienia): nie ma czego uruchamiać.'
    'managed.inventory_failed'           = 'Inwentaryzacja nie odczytała {0}: {1}'
    'managed.agent_settings'             = 'Używane są ustawienia stanu {0} firmy.'
    'managed.agent_settings_none'        = 'Brak jeszcze stanu firmy: do jego nadejścia używane są ustawienia domyślne.'
    'managed.agent_settings_last'        = 'Kopia wmanager-agent nie ma teraz stanu: używane są ustawienia ostatnio zastosowanego stanu.'
    'managed.agent_source_password'      = 'Źródło pakietów {0} wskazuje jako hasło sekret {1}, którego teraz tu nie ma (provisioning nie działa jako SYSTEM, do którego należą wartości, albo agent go nie ma): źródło pozostaje bez zmian do przebiegu, który go ma.'
    'managed.agent_secrets_problem'      = 'wmanager-agent nie może podać tutaj wartości sekretów ({0}): należą do SYSTEM, dla zaplanowanych przebiegów wmanagera. Tutaj skrypt, który deklaruje sekret, nie zostanie uruchomiony, a źródło pakietów z takim hasłem pozostanie bez zmian.'
    'managed.computer_groups'            = 'Grupy komputera {0}: {1}.'
    'managed.computer_no_groups'         = 'Komputer {0} nie należy do żadnej grupy (tylko lista wspólna).'
    'managed.group_no_files'             = 'Grupa {0} nie ma żadnych plików w stanie firmy.'

    'managed.scripts_section'            = '--- Skrypty grup ---'
    'managed.no_scripts'                 = 'Brak skryptów dla grup tego komputera.'
    'managed.script_unchanged'           = '{0}: bez zmian.'
    'managed.script_starting'            = '{0}: uruchamiam.'
    'managed.retry_next_update'          = 'ponowię przy następnej aktualizacji'
    'managed.retry_after_hours'          = 'ponowię za {0} h albo po zmianie skryptu'
    'managed.script_timeout'             = '{0}: przekroczony czas ({1} min), przerwany; {2}.'
    'managed.output_reader_failed'       = 'Nie udało się skompilować czytnika wyjścia skryptów ({0}): ich wyjście jest czytane do końca, jak dawniej, więc skrypt, który zostawi uruchomiony program, nie poda żadnego.'
    'managed.script_exit_code'           = '{0}: zakończony kodem {1}; {2}.'
    'managed.script_done_reboot'         = '{0}: zakończony, wymaga restartu.'
    'managed.script_done'                = '{0}: zakończony.'
    'managed.script_not_now'             = '{0}: nie teraz (na tym komputerze nie ma jeszcze nic do zrobienia); kolejna próba przy następnym uruchomieniu.'
    'managed.scripts_state_failed'       = 'Nie mogę zapisać stanu skryptów: {0}'

    'managed.jobs_state_failed'          = 'Nie mogę zapisać stanu jobów: {0}'
    'managed.job_starting'               = 'Job {0} ({1}): uruchamiam.'
    'managed.job_timeout'                = 'Job {0}: przekroczony czas ({1} min), przerwany.'
    'managed.job_exit_code'              = 'Job {0}: zakończony kodem {1}.'
    'managed.job_done'                   = 'Job {0}: zakończony.'
    # version.psd1 ({0}: the entry, e.g. Groups.test.Url; {1}: its value)

    # Secrets for scripts and jobs (Secrets in the configuration, # wmanager-secrets: in a script)
    'managed.secret_name_bad'            = 'wmanager-secrets: ''{0}'' nie jest nazwą sekretu (litery, cyfry i _, na początku litera, najwyżej 64)'
    'managed.secret_missing'             = 'konfiguracja tego komputera nie ma sekretu {0} (Secrets w provision.config.psd1)'
    'managed.script_not_run'             = '{0}: nie uruchomiony: {1}; {2}.'
    'managed.job_not_run'                = 'Job {0}: nie uruchomiony: {1}.'
    'managed.run_as_bad'                 = 'wmanager-run-as: ''{0}'' to ani user, ani system'
    'managed.run_as_twice'               = 'wmanager-run-as występuje więcej niż raz'
    'managed.sessions_failed'            = 'Nie da się odczytać zalogowanych użytkowników, więc skrypty i joby uruchamiane jako użytkownik czekają: {0}'
    'profiles.removed'                       = 'Usunięto profil {0} {1}: jego skrypt {2} nie należy już do tego komputera.'
    'profiles.remove_failed'                 = 'Nie usunięto profilu {0} {1} ({2}); następny przebieg spróbuje ponownie.'
    'profiles.read_failed'                   = 'Nie da się odczytać zapisu profili sieci utworzonych przez wmanager ({0}); teraz nic nie jest usuwane.'
    'profiles.kept'                          = 'Profil {0} {1} zostaje: jego skrypt {2} nie należy już do tego komputera, ale ma go inny skrypt.'
    'profiles.repaired'                      = 'Naprawiono {0}: aktualizacja go zatrzymała albo wyłączyła.'
    'profiles.repair_failed'                 = 'Nie udało się naprawić {0} ({1}); następny przebieg spróbuje ponownie.'
}
