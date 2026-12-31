; Makes the installer for Windows:
; makensis -DVERSION=4.0.0 -DPROGRAMS=folder -DNOTICES=file -DOUTPUT=file windows.nsi
;
; It only writes in the account of the user, so it never asks for the rights of
; an administrator.

Unicode true
SetCompressor /SOLID lzma
ManifestDPIAware true

!include MUI2.nsh
!include LogicLib.nsh
!include WinVer.nsh
!include FileFunc.nsh

!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\Malyx"

Name "Malyx"
OutFile "${OUTPUT}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Malyx"
BrandingText "Malyx ${VERSION}"

VIProductVersion "${NUMBERS}"
VIAddVersionKey "ProductName" "Malyx"
VIAddVersionKey "FileDescription" "Malyx"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Apache-2.0"

!define MUI_ICON "malyx.ico"
!define MUI_UNICON "malyx.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\malyx-app.exe"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "French"

LangString TOO_OLD ${LANG_ENGLISH} "Malyx needs Windows 10 or later."
LangString TOO_OLD ${LANG_FRENCH} "Malyx a besoin de Windows 10 ou plus récent."
LangString RUNNING ${LANG_ENGLISH} "Malyx is still running. Close it, then try again."
LangString RUNNING ${LANG_FRENCH} "Malyx est encore ouvert. Fermez-le, puis réessayez."
LangString KEPT ${LANG_ENGLISH} "The files in quarantine stay on this computer. To see them, install Malyx again."
LangString KEPT ${LANG_FRENCH} "Les fichiers en quarantaine restent sur cet ordinateur. Pour les voir, réinstallez Malyx."

Function .onInit
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "$(TOO_OLD)" /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Section
  ; The version that is already there closes itself.
  ${If} ${FileExists} "$INSTDIR\malyx-app.exe"
    ask:
    ExecWait '"$INSTDIR\malyx-app.exe" pause' $0
    ${If} $0 <> 0
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(RUNNING)" /SD IDCANCEL IDRETRY ask
      SetErrorLevel 1
      Abort
    ${EndIf}
  ${EndIf}

  SetOutPath "$INSTDIR"
  File "${PROGRAMS}\malyx-app.exe"
  File "${PROGRAMS}\malyx.exe"
  File "/oname=LICENSE.txt" "..\LICENSE"
  File "/oname=THIRD-PARTY-LICENCES.txt" "${NOTICES}"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Malyx.lnk" "$INSTDIR\malyx-app.exe"

  WriteRegStr HKCU "${UNINSTALL}" "DisplayName" "Malyx"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayIcon" "$INSTDIR\malyx-app.exe"
  WriteRegStr HKCU "${UNINSTALL}" "Publisher" "Malyx"
  WriteRegStr HKCU "${UNINSTALL}" "URLInfoAbout" "https://github.com/maelmeriguet4-glitch/MalyxScanner"
  WriteRegStr HKCU "${UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKCU "${UNINSTALL}" "EstimatedSize" $0

  ExecWait '"$INSTDIR\malyx-app.exe" resume'
SectionEnd

Section "Uninstall"
  ask:
  ExecWait '"$INSTDIR\malyx-app.exe" uninstall' $0
  ${If} $0 <> 0
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "$(RUNNING)" /SD IDCANCEL IDRETRY ask
    SetErrorLevel 1
    Abort
  ${EndIf}

  Delete "$SMPROGRAMS\Malyx.lnk"
  Delete "$INSTDIR\malyx-app.exe"
  Delete "$INSTDIR\malyx.exe"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\THIRD-PARTY-LICENCES.txt"
  Delete "$INSTDIR\uninstall.exe"
  ; Only if nothing else is there.
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL}"

  ${DirState} "$LOCALAPPDATA\malyx\quarantine" $0
  ${If} $0 = 1
    MessageBox MB_OK|MB_ICONINFORMATION "$(KEPT)" /SD IDOK
  ${EndIf}
SectionEnd
