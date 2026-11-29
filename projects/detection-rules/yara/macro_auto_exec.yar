rule office_macro_auto_exec
{
    meta:
        description = "Macro text that runs on open and creates a shell"
        author = "Josiah Shields"

    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Auto_Open" nocase
        $auto3 = "Document_Open" nocase
        $shell = "WScript.Shell" nocase

    condition:
        any of ($auto*) and $shell
}
