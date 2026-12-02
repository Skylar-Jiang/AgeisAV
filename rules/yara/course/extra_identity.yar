import "hash"

rule Course_Identity_Extra1 {
    meta:
        description = "Exact course sample identity, not family generalization"
        version = "1.0.0"
    condition:
        hash.sha256(0, filesize) == "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
}

rule Course_Identity_Extra2 {
    meta:
        description = "Exact course sample identity, not family generalization"
        version = "1.0.0"
    condition:
        hash.sha256(0, filesize) == "e1764f7ada1025ab76bc1aedaf15388bccad85dc3a9bbdbf49ceb0a58c6c76c7"
}

rule Course_Identity_Extra3 {
    meta:
        description = "Exact course sample identity, not family generalization"
        version = "1.0.0"
    condition:
        hash.sha256(0, filesize) == "817a695e53a1d6e24f2c701751b4d18468f20698f30fada420dfba6e21a09797"
}

rule Course_Identity_Extra4 {
    meta:
        description = "Exact course sample identity, not family generalization"
        version = "1.0.0"
    condition:
        hash.sha256(0, filesize) == "131b141acb1c4b1eb1b1654d7166feeef9dba521cee4216abd2d9ad48370797b"
}

rule Course_Identity_Extra5 {
    meta:
        description = "Exact course sample identity, not family generalization"
        version = "1.0.0"
    condition:
        hash.sha256(0, filesize) == "730a41a7656f606a22e9f0d68782612d6e00ab8cfe1260160b9e0b00bc2e442a"
}
