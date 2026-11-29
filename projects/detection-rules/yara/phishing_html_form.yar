rule phishing_html_credential_form
{
    meta:
        description = "HTML page with a form that asks for a password"
        author = "Josiah Shields"

    strings:
        $form = "<form" nocase
        $input = "<input" nocase
        $password = "password" nocase

    condition:
        all of them
}
