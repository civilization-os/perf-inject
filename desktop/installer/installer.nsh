LangString PERF_INJECT_STOPPING 1033 "Stopping existing PerfInject Desktop processes..."
LangString PERF_INJECT_STOPPING 2052 "正在停止现有的 PerfInject Desktop 进程..."

!macro EnsurePerfInjectStopped
  DetailPrint "$(PERF_INJECT_STOPPING)"
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /IM "PerfInject Desktop.exe" /T /F'
!macroend

!macro customInit
  !insertmacro EnsurePerfInjectStopped
!macroend

!macro customUnInit
  !insertmacro EnsurePerfInjectStopped
!macroend

!macro customInstall
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, i 0, i 0)'
!macroend
