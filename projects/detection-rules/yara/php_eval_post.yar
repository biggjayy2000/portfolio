rule php_eval_post
{
    meta:
        description = "PHP page that evals something from POST"
        author = "Josiah Shields"

    strings:
        $php = "<?php" nocase
        $eval = "eval($_POST" nocase

    condition:
        $php and $eval
}
