Description: TriageHound targeted registry collection
Author: TriageHound
Version: 1
Id: 0d8f0a54-6b12-4b7e-9e43-8f9a4b5d2c11
Keys:
    -
        Description: Run keys (SOFTWARE)
        HiveType: Software
        Category: Persistence
        KeyPath: Microsoft\Windows\CurrentVersion\Run
        Recursive: false
    -
        Description: RunOnce keys (SOFTWARE)
        HiveType: Software
        Category: Persistence
        KeyPath: Microsoft\Windows\CurrentVersion\RunOnce
        Recursive: false
    -
        Description: Run keys (NTUSER)
        HiveType: NTUSER
        Category: Persistence
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Run
        Recursive: false
    -
        Description: RunOnce keys (NTUSER)
        HiveType: NTUSER
        Category: Persistence
        KeyPath: Software\Microsoft\Windows\CurrentVersion\RunOnce
        Recursive: false
    -
        Description: UserAssist
        HiveType: NTUSER
        Category: Execution
        KeyPath: Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist
        Recursive: true
    -
        Description: Winlogon
        HiveType: Software
        Category: Persistence
        KeyPath: Microsoft\Windows NT\CurrentVersion\Winlogon
        Recursive: false
    -
        Description: Image File Execution Options
        HiveType: Software
        Category: Persistence
        KeyPath: Microsoft\Windows NT\CurrentVersion\Image File Execution Options
        Recursive: true
    -
        Description: AppInit DLLs
        HiveType: Software
        Category: Persistence
        KeyPath: Microsoft\Windows NT\CurrentVersion\Windows
        Recursive: false
    -
        Description: Defender exclusions
        HiveType: Software
        Category: Defense Evasion
        KeyPath: Microsoft\Windows Defender\Exclusions
        Recursive: true
    -
        Description: Defender policies
        HiveType: Software
        Category: Defense Evasion
        KeyPath: Policies\Microsoft\Windows Defender
        Recursive: true
    -
        Description: Services
        HiveType: SYSTEM
        Category: Persistence
        KeyPath: ControlSet*\Services
        Recursive: true
    -
        Description: USBSTOR
        HiveType: SYSTEM
        Category: USB
        KeyPath: ControlSet*\Enum\USBSTOR
        Recursive: true
    -
        Description: BAM
        HiveType: SYSTEM
        Category: Execution
        KeyPath: ControlSet*\Services\bam\State\UserSettings\*
        Recursive: true
    -
        Description: DAM
        HiveType: SYSTEM
        Category: Execution
        KeyPath: ControlSet*\Services\dam\State\UserSettings\*
        Recursive: true
