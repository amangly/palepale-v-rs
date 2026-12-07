@echo off
setlocal

mountvol Z: /S

set boot_directory=Z:\EFI\Microsoft\Boot\

if exist "%boot_directory%bootmgfw.original.efi" (
    echo hyper-v-rs seems to be already scheduled
) else (
    if exist "%~dp0hyperv-attachment.dll" (
        set "hva_src=%~dp0hyperv-attachment.dll"
    ) else if exist "%~dp0hyperv_attachment.dll" (
        set "hva_src=%~dp0hyperv_attachment.dll"
    ) else (
        echo ERROR: neither hyperv-attachment.dll nor hyperv_attachment.dll found next to script
        exit /b 1
    )

    attrib -s %boot_directory%bootmgfw.efi
    move %boot_directory%bootmgfw.efi %boot_directory%bootmgfw.original.efi

    copy /Y "%~dp0uefi-boot.efi" "%boot_directory%bootmgfw.efi"
    copy /Y "%hva_src%" "%boot_directory%hyperv-attachment.dll"

    bcdedit /set hypervisorlaunchtype auto

    echo hyper-v-rs will load at next boot
)

endlocal
pause
