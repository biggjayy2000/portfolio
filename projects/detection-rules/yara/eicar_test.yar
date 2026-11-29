rule eicar_test_string
{
    meta:
        description = "The EICAR test marker. This is not a virus."
        author = "Josiah Shields"

    strings:
        // The full EICAR line contains a backslash, which is awkward in a
        // YARA string, so I match the marker in the middle of it.
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"

    condition:
        $eicar
}
