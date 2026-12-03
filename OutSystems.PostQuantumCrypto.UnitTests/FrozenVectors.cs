namespace OutSystems.PostQuantumCrypto.UnitTests
{
    /// <summary>
    /// Frozen wire-format vectors (format version 0x01), generated once with this library on 2026-12-03 and checked in.
    /// They must keep decrypting / verifying in every future release: if a refactor changes the combiner, the hybrid
    /// signature message, the envelope layout or a header value, these tests fail even if round trips still pass.
    /// The secret key below is a TEST-ONLY key that protects nothing; never use it for real data.
    /// Do not regenerate these values to make a failing test pass: a failure means stored data would break.
    /// </summary>
    internal static class FrozenVectors
    {
        /// <summary>Plaintext sealed in <see cref="Envelope"/> (UTF-8).</summary>
        // Frozen test data: the "OutSystems.PQC" text in these strings is intentionally unchanged after the rename.
        public const string EnvelopePlaintext = "OutSystems.PQC frozen vector v1: hybrid envelope plaintext";

        /// <summary>AssociatedData used for <see cref="Envelope"/> (UTF-8), in the canonical layout the README recommends.</summary>
        public const string EnvelopeAssociatedData = "app:v1|tenant=t-001|entity=Document|id=42|keyId=kem-2026-01";

        /// <summary>Message signed by <see cref="SignSignature"/> and <see cref="SlhSignature"/> (UTF-8).</summary>
        public const string SignedMessage = "OutSystems.PQC frozen vector v1: signed message";

        /// <summary>Context used for both frozen signatures.</summary>
        public const string SignContext = "frozen-vector-v1";

        public static byte[] Decode(string base64) =>
            Convert.FromBase64String(string.Concat(base64.Where(c => !char.IsWhiteSpace(c))));

        /// <summary>MLKEM768_X25519 public key (1219 bytes).</summary>
        public const string KemPublicKey = """
            AQEBnyt2S7tBXRIH8rvK8yMvMvcuKUIH41A2wKA61RG/AQOys1V5USFJi/UFeKGh3DYX9fZ/zyYISMaF+GG1XaqFviVj8fev
            xVRXRdZaLJETfya6O2U+tjtsaoc3XnopiFyrUbShY7CpPcxX6xNIpdxKwMMLMwVT25JMqrGk7UBdpEWaG4GygsZx6FO+cEA6
            kXhYZ3Ym1shcexK2Z3eR9muHoJMFCuscr+yfmEeKaVJUNxa/bOrDiKtN+FFNrdM2OpGYropzjeJfV1HDrVtf4Fsi47I5q7Rb
            V3MW2TQr6DQu7DDJiQSoGRQUi5h4dlKV4pmF2KF4qeu39jevuQKFN5YoBLW/VEYxH8nKLKBFzVKfEWs5ZDCkWWNT0EOgjGZg
            xCp+XMA/O0hSrQnJMiWooFWS3HaMWBiR1IlwVIIHcGfKlUud1cSmKLQRftqs/phnXsZHAvOq+2iaZRchKGs1zEBsTfCqZ/zK
            z4AvkQLFmJiqR9YhHOaXQOqUSNYFNChtiAFBMbPMzwYKNFe4+ACHpGIJYetmI7QbHRM1DkunROGbbiN3/dQm0wyYD9kzgmJz
            XIRyRiACVYBBh6h/i3xqDeyf+WU9dIKzh3Qgp3duWUOtAQc0WdVoFJYpKWM2CDWALvER3qgp3yfMKuazV5edhZhk4vB3F3Og
            nGpoFAlnIvGX4oB8wLdxUxbLvPnAnDNCuvMTOPcI/II8MvmiPcgQWWdZisWNMzlkgSdz9UputxiGMqtQbWBY+XIeyDuluRB3
            y/AFxTLPtFI2VzRvssJPaawhgLBgVQEIrXUQxVu7lBBso4liZ4o6JNQ8JbEFJUEgbVgOi7DHqLic7gVZbicTJhqe+JovYvPP
            UASYP9U0vTxh/0IHVSa+wqcZ3YgoGHOfUwIcylKzDVuknkiQ2BcYeIAUSUK4c8cS0JuRUaqZEZJz/hTGQMusKpOHhuO4JCis
            46kDX+yvmPTOVCy6LGdVbqOvteChIoNw2mMYGClg2TyKUVxHgSCcMdRTb5p7rVgtxaaHxqdZrgDGQfWlc8wNDzSgN2qb8igS
            00qKngd/VIWVlLhLGjGP0syOmSk7AA2Adry9J/G7luArvJCVlUQxE7eCesuLjbrGPTpg5DI4H1hp8PQyz9wM9BkZ2WARW0ZS
            qTcxo9syYvdxjoQFDeNgc8RwboKoPRaQrGS5WmhtbwYA0vZqymULDtI+c3Nt3ADFTZOCyeWDgts6CAxlVpWoPUcsfaigGXxo
            64BCboiTuSJ+4UNUOiN1/ilIGJg4H7N0gbKorMiKkwpdDZWa7uKun9uk9bjOR8Mw8LZli4NpVjVjmHIfh0tMkPHAE9oXEfxB
            HEFcybeFUis7q7TB8Nc+OqJKJzx1a+IGZRgIwCXFLeO0mpC/eLFmTeee0uFedNK0Kddp7XkyVtxfOxxlqjKXc/Zp6jBcE2oA
            hpG55ISCYZB1P1jBzhVUywpx1iOGzeIec0CAKJhqwgIyMHfCnsRXgrpMgiUa3th1Ssg7EJBIM1p1dVmfUfBLFfm6T7rJ0YhB
            UAB5Fc/sPqjPbCFU0SXrNJEdYNkvw9y2c+v298hC8xxI5nVCRxT6vPx53W0QAQQu6ZGy4f04EhoHEx6l1IuunqK3Uw==
            """;

        /// <summary>MLKEM768_X25519 secret key (2435 bytes). TEST ONLY.</summary>
        public const string KemSecretKey = """
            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
            """;

        /// <summary>Kem_Encapsulate ciphertext to <see cref="KemPublicKey"/> (1123 bytes).</summary>
        public const string KemCiphertext = """
            AQED43N0dAAfowHEgX4yeeyoiW82MDmwe6U8FRBgt5MN28516T4U1dPATx7yGa1hzNyI2JpJ77revZDRB7Va87mQsBqTJWpH
            QSSfu0uoM4rh3g8sk+Dwea0Bpg6B1htV0/TGmmVKaZR0NFnIEQ85LY8DiPX31CIbE9bE/VUyiAKpjFbEGODwkKq/37KMTqGr
            dTU37QtkZb0UA+3G4KrQIOomhe6rRaVr8xc7uznNPwiV5u8wJKHLfl9UyK26t5E6vDkKUG9IwpDmmUXaahfbJStZJitq8oMT
            1COYG3UPEnVI5p1iqPJ6sKYWLZeV8bnEVr3W/27VaYzeFgD6yCCHHNPWea0C05Hsi5ldcuCFDk/LiH46SiAEMaZ5+MXQ8udw
            w9xdApWK7g6TozP1sjYdUEH9j5BHUWBJIdprhp/ngAa8Sfctbz1vMqW6UYob4jmmPowBNXOMwtdIpj2+6k/YumI4uBUcPLcO
            eiM61E7FePNX/CR8utHy7TduTdLleZsz+uZdarta3bbjyfF8ZlBA3Vs+YYiAn/RMImScStU3ecNd27IZKJClQNLP8F9nSKNX
            n51vbUdyB/ihWgjSPq2V6XlVy7t7vaI15K0SNDskP73EugnXJuwbyW84/hz2Jc3iVE/kHNuXG92I6sLuCj6YS5DIDj90r97v
            PqjlHm/s9GssG11ieFiYLyZWyHj37Nw8ylL8lj1n0AuF3m3dzTZ6c7D3VFHijK6XGAhB4n1O+tHt94qTBniR/ygKg7POkMn6
            qIv3X2OGF7hPx6/GiMVZ2/s5Bt0Irz5SIHxcpv7sQnjRjHDDxZjV1GyHBIsPzPvnqblCHFBHnn/7rVgytOvigRyh1UdpFxJq
            UjVQH/aG94NNiZHZjySKKDAImvh+MM8LYDGT1Sa/3ls9clbIUibEKBcU1XQNPxQRe0RdMHZEynGvIcXdwDFyKy5g0UYxRITd
            7IAf4flcB2WLjuRwVA2kGZQHyBTOo40V4ciiDp6H7La+bn2xi9GJ2aXy94Es/pHWH1iK2B35h1kKZfinynorAEufHmHaQZnW
            dL/p2VdWYloRKhgK5K5h6qPcztUE5PNpMI5O1C093TFPKZlmMJKrBIhGKDrAZ63nILkVisG1HU6G6qTcSM1uHhZOiIXQm+0k
            U11FRMzR1MHWJQ3+kijD8WRRl8++yaxkTVUwVrTVkNeVOJoX9upvlG5QzYkMp+Pv6uhB0EWRWqy2YQBpCknQWS6v+doWnGd1
            a7ss3FwCiMvcE7NDY8ySHvLg7jFxA/DF06pzRvhpmgGzGTasrAroGCm+qD22yJvCYE0cYLA3/ahLdPhJLvjzT2KW2tJrMLV+
            ZU1qO1JBmkdkkPJAfU9LFYz1OPUGfFb2Dre42fl8KsjnLkXg+EGO3/Uxq4jd2+VJ2X74pUomJDPfXGGdKfFR+099mCbaGY+5
            x66zG8rOwhlWpb+1ik3wLwT0Jqoj8oEtqizRx/VUqDxzILKq0WONiXMCVg==
            """;

        /// <summary>Shared secret for <see cref="KemCiphertext"/> (32 bytes). Decapsulation is deterministic, so this must match exactly.</summary>
        public const string KemSharedSecret = """
            KFbNjeV9qgaEYXb9Q/pXI8XHXsB6IW7R2TSZJ/Jb33Y=
            """;

        /// <summary>Hybrid_Encrypt envelope to <see cref="KemPublicKey"/> of <see cref="EnvelopePlaintext"/> with <see cref="EnvelopeAssociatedData"/>.</summary>
        public const string Envelope = """
            AQEE3WaVSung+1+NV23tkU/GO35nkmg0w3RLuX9z/c6kIKlwW9kXQU5XYz5gKSCl8SpqRD+jVYqLgu6NuDLuDCaTqnIju7nw
            2z1qv4JzpKPoewxTVi1M+wmUg6tL0cCtxdP5wy9ThxDhRxcn9KWgZFO7qzREXY0AfMaz140iQdOzi4Yt3XxF8lgnxvqn6F13
            rD5gD2SrQcVEDN4+z9x4zaAFLVkhVpE3rIZiMxkRk6IJHqmSvMqPfVkMPy393BXupWY0lwPJiOJabGuH3q2AW+ZB+VoYCWo4
            O9c/quRB320E9YIlB+NAGihEwEZBi/tKBip2pz8peGQ9MLrLUWT81dPHIHtUtfndxSIZmF3MWVfOJ4oFAzcnTsq3zA13K70a
            VoIy+GTXJpT9CwlTiTKv5ezjOL1q3J02GPwZAGiEB2i5PnTmBhR2NpwDjN2MJb+Sj1I6JD623xeJurM1ilq/W0J1lYvkyoAi
            +k7bXqb2BBXade4OHALyCAwZfu0szleQGn9STTWrumRuL0H5KHj16Ue8EOFjC2BaRIzgQLkofRyWLWuUng/tVbuxTNlxHggc
            7l1cSkZ33YXgkN5eiCUc0D87aLEaaHIja/lA6VsICw6z4ZBsbLoR6aJvH+kmAzTlDIE+Z7J6o4QaWkibuCZ1imDffbX0DgiE
            YD23stD9swota4+PktbH05c+x2aeX55Cng15tHh2IEaSQ2mWr8zA1pZkMKLohUxjx8RdDHrMX6EUcBPvWCD7ZIwCEpsIWNjs
            giqE7laAp7aPe26hGko4Kn4OeJGH598ul7PtjoTtRFi8DKp/Wxm9xWYhdRMahkFbRp1SbV+DbmSbcgyZY6GehT15pQUei843
            0HGFGHvxzkcVWQ5EMXks7YZHp/LGqbLyFV7OFXimpYiBTJUddiBsx1dJqyocNIWBn/yDscDqUjwOEajIABj7yGX1cI6+woKB
            35HrG/bLsFiOa//vOJ+co1eG0RSNZrKscl89oGA6y/Jn8zmixiaiOHjwiZul57zJVcAPhAM/24lQsHkisGx+bdO9Z0azMZ0A
            VkroUS7XsODe1yOyl5Kxtm6FL+kV0wy/IP9F6+GBCAevommF5BxUXPu8ZdYRnE0hoJIhl1oRWKLrobiFC1Ea7Ud0fd2nsF2Q
            bz4ivyTw+Wq8pVPo7k5YIQzwbURxO7hFm9lDPqqIORzzwDVh2TRxPZLJpu4On1iJ4RVnd2ClbJJNosB/2o7jo8n+qz04jYg6
            i+VfC0SgZMiFp+ahH5sqhU33kgYOft+Vnog7toiSAv6joSk4Ie1LCUHT7qyzifr8P1pmLa1tQI6yraz7moq5zcpdPBKmNJrn
            KDiG1Sa02q6UUTpXDI7ZyoKWhPmGv1FIDaREUkUYhDT9Mx1pXhKFXTRr0qYF4p9PIxZrARXbogN1cDQnz13GPGAQgPpP9AGO
            x67Ut8rnfJ2acIiRvPWbvN/S9ceWMMCZlxA53Aq9PjZ8g/mA4T1zAvWMI1A8ObCufk5dpKU9mE7CO6Cl0UX9M9V3BB+naglV
            h+kVQyPaaRo+jH3x+xlHF6ddjGq5p3Q5FJO7XMiMVyixZJe5YToPQvnimTEbQ1pkV3ysRHE+gg/J
            """;

        /// <summary>MLDSA65_ED25519 verification key (1987 bytes).</summary>
        public const string SignPublicKey = """
            AREBLZweNXHRpB4TJiCgkKbjwhc3ujqnH1hn/igvCF8maNOkVOrXm08x02bbWS+7VtNzjmFD6OEc/k2xo58dfOZCRAqyjm3Y
            80Pe3hSCLXgSmNl5LfC1SJoyMZLFlpP6OXjhhdDE8ZnOWbiQgHTfSpnKuuf6d49hKe8EA+4yUHIjj7/k6zE8BHQEBlGNEHyh
            +4B1mdi43Dgs8fixneDI0uRmBajsJWqqwsrAIoK1roy+/Kc4jhOlBwIMEWKIGPm6s/xvrONsQ8KdT/CZWCJxquIv6jZTiD4j
            Mx+K0nJHlrh6Yws6Mu0MOAfDbpvaF++o8Wbx581P0O5g6rDwBOy6wJcODWdOJ6pBrgYi+VZD3R/fiqKYbWkqq0ALYxd2JcNo
            2s5Y7YKuB6kgsQdMtY7tndx+MzGWmU80MT/0MLfAX+8OEJiHA5w9bvRHC8Peyx8ucp/R2K+i+KRh3dfy1kDaH49w8KSwU5cq
            gwOQC5JwrhldA6qQt0LlYl3y/ijHbdhMeYZngqynj/GDz2FZCLFFKjs+/v+gILPOOoXoJTbmHiB9Iir0U0yt0jzdYLLTBoKc
            TD9eTertJ9Hw6ayFOoEB4Rp9uhpQlO2VaLdvJhWxfzzNzIqvVQ1z+9nGcb1JNKS8eNObRWrhe3oEucijRAldUZ7vdBW/S2gf
            liRNOZ0f8VFqxek/oroLlgBiTF+LEiwNyM6yuU/BDSdKamCHEf+IpNrLxZW1wJMJyybkauAFcNu4V5ZjnWqSr1P4uVd/Nf3+
            WDmX7kZAqSEo8QSQTDAm+JKRkOFxRmxVvd6o6fTxEMf3vhNqJCEaRVB6HbcjR2uRuvsG3iXbz0ios4jWbdzz5+LmBrDwwziX
            fdrurg7yAPvhqfK7q2zIrj5AO4n7KiHD4rsAuJ5VcD0IEqg58FunFHPWn1j7/rncn4/a4QWYD6GH298HYizFYgDZeaiHbL3L
            Y2Rl96fE71D9ceshS2iFIgazFPQZJ+5hL4Hw0UydxhN1u3CdGdmhc3M0/xWzpXvSxZTHVvF9SkYYxDdFygWtsQzLgRr/fhc+
            V0VHPoNihslwFNR4Xg5AYRFI1GQ2cNIJM6emkTREwRHprmJ11vCJbTpyqYv5OdimMhYdgL7y/yogpVgII59qBU+IeU2iT6QK
            LKN72AE4A/KiPnny/t2SX6/XZbsJnPJ3C9T3xEWoKceAv8OyWJwGx/jNG7O/CpDWkAnc53kWyD+JOmm2JzuCMNk/VbQIPGM1
            dRSnMLF6WIfKC9DHZHccV49Z7rn3RqAOG4UZxjeqMufKMeoo30JtKjGMiinwTL/2RVlvMNwMocvTm5njeMS3Rt+0LF5rtXaC
            lOgkUFblRjxe4+FruLi1B7+XhQWqss0BkwSvq4EBUIm8IedzHSX57cbiLNmeefrHjU8PzV9ut4V4NbcHWXXxK7zj/iwiaT5a
            ku+X8tJ+AxFN+rP+BonDgvBuK/XlliQUNe73FnoZy6FfIb0mjikzEkhW2UygKrl8v5NXVHcmD+WXXHFG/ssIuNFQvNKQe+oT
            Pe01z+hOxUANZDIaNmG2ZbdqT+hNzyotnErrgNcOebZe0H6X/n3Y8eA+nWghSC1CjZgjmcdpTv13CCHLaXissMd+fojkS75s
            FW/UFZ3U0HzuAfeZYtw3sxSnohA1/8BH4JxtRo893mdO4kjMIQFakcwNn9HIa3BogwFknZOYtXUBcyUkQwgBpFjcFNiUDALy
            /99P99PfRYbPuAThnR1wjQzwczdZX47qwCKlHoab0FYfb0kUKeREfJz5bOHMLo5r6Nv4rx8fzRAIc6WNX6XGcwRmjc0rayjC
            YrVTMl6Pk5wpvx2VJNm9RmiMdt29VfJe5nwG/I1A9Z26fEld+elBlJvTLhHSNF7zVc/Gd9pMGywRRsv5ZMoM4t5wzI9yiwqH
            25S3W0b8hEMZ4TTeWwk4ftWaO3WpOrJGnX0S5j9X1UzDAw6ppgjslL4mzL3ebuj1RhCjuDDSv5SI6y+OhPJZadwlZklDuOhB
            3lAiZ4F8HKnFHO8bTZPZFOCVMkbZtaVIgKIydhH5i/8dZy5xLM6IccXr90aiuvbgQ0jkIzKYtjSevSlb9wcrk8jEl5z7ADQJ
            c/ydceJOcQBu9pTaHupQW53p8/W0YhdHs64HNEkvNKNY9nBl99xQySEYrA4FphM+KQ9Fyg8qMOT0aLPY7gNVLufhJ4Ro+RKU
            o0+2sUm4IXTvjVJ1FkApYoUjZ7Ki9M5fRh9HvECBUMGKuKgZYzNsjZga2t5dww11RFsiQnk/F2Tj+MgE2DIUPSXfxJ/C4NRk
            YR871uq2E+fWfK7JcWUH1NVEOSSzRXboBuWmW8p14SBZgIAadncpgJmKaeK78wz6vQM1xR/0RIH04WzGhaMyzsZFTyW8jRZD
            5n/CG2JVYP953B5fROKTB44gxqHN7O6jcEbxeUBoTx+Vt48hoZCtgxBPqT2YLNnGLxKUmn2Q2RP0+3AF1kr1BnmWgW8DEbL5
            hW9BRUtscNV4BwRj+u1nZkVT8H8b7w0HwIrC+ZgtjhYmcpNpO45EkBSDXxGR1Fu+ALr6LoR8uTsV7cm2i8gOh9o3E1iqWtml
            PSurh6vJ/HC0O4idunQHKznRziLN1rU1EryUE6a7LooyoFXTvGLkRisxtA==
            """;

        /// <summary>MLDSA65_ED25519 hybrid signature of <see cref="SignedMessage"/> under <see cref="SignContext"/> (3376 bytes).</summary>
        public const string SignSignature = """
            AREFZwQBDi35Ob/CMvjCYjBuEUsvgPBfJF4Y8cefs6u7r2407r+6ubG/pyrFHgRPBz/HRYOlNUFYu9sJh4+FN1Pl0mLzM7Rr
            NwJhMGxczCt0GTxKGoSzJOzOrv99nDBjlBDAGunnYf7nTWnfbwAkTAwP+HmSVTvjmWTvaBD3vUeRVc6KYHfqlVG5IkDts1bw
            FXld4be1PhBnHSWCtdk3d8H9Y2vmXlOaXIslfu+JSWoGXNp1NQj2NOCcMBvuUCHpeD60g4QSdtqu3XnkGkIWgea05DJUpeiK
            QQTXotIUcUjpsHw26FTBxST2fu22zq3VGQ3C7qNAnZW95UksWZKTQ+xPL8iXi9UjILuDdvzcmf461rNuIkyX7vTOPHcFua6v
            Abq4tlBQbBkeNV9w4jk7rEyRxoFEdcm+YpT+Vga7q2dH5b198WItYEr2t9mGaNBeZ6bNuf/v+aJ4Cm/bglYjanmffoDPXsTp
            h2m/AIIIclX9NL1Ap9lQMbYLNfWBkWVxpLjG1oahOUZ1q2YN9ry+8P4RkcDSurDYDJKwrBFj5oj4Nt5y/TFS+vXYLZp7k4QX
            OwXkpteMkIqPmQEPx05XML7LkhIo+Fhbphfi2Blv1nM3PNPRaPrWtpE1cTqK/7GsPAKqdaAv68t/ke/qK2Iw6raoCc488bFa
            nZMyuYwOwDXNEytGkfdN7MZVrDavvtq1ykD2lUdjYOKi3D4hqKjrOKBEvf6g6wWAXCauMqTYkODjNr5t5cbB5q57stsgI7J+
            TCcnG5Qt/6HQ4nbhhA69YCKJO6VfpGx7nL0yFXbwC8Ieh6qQzoqZyAy04UseIVbX+osJPkb+l0dBSHld2ClFxtOCDgsaqMye
            xxv0KpJcAOkqYiptDz4Z4lPkxGekbbyapU7D1wsE2qnJn2hBpQ3TZi8nyf5Ko8W2hsjpvnapOiLpf77RZ3VyPOEW7kSN8ier
            ABIu+lQA3a9AVyN3i4u4UiKxCkK6hylXWghqPhcCaW46VHyI6QF1xWdtkH5fFEXAiGby/Sv53Wo2CzenMNaherbVnINQ/mOq
            eDtD/VjG/Uj6fcNcq8aMr70a08KmF6NRZTQuwBBuTI4cCi274MtbTvQSRACixUogh8j/E7/qSN28RBTsHi52FHJlUXfwIBLM
            McAo2Mo7nRz85ldaO6xxXNtfEpGfvmQCEqMVACBiUZP6i8zbT6w8fG9x4xq8CaFzYaapNDBfBABDKMQT7XyjyfvOzw0LJW9V
            X+UjHeS1uMiokjxNXRoJUW8/dwlWt0zYQ0D/OVGA0gWvE6TSoLXnFOlBd5YkY1gZCRWszFMcuTKJYe84teBx1cXvyYSmi6Kd
            ZNP+9fNzzVcCwedCzUj1zLFVyepCkgXKBYqSkGZZNDkZxl9IEIMyfGxVY/Xcfc/4FNpNvthCYLgKftuB4KTff2H3mACtm1u+
            bgzJmU4jUkG4qJHc9YTq5Ra8TGOKtVmOvyDiq2/6JuXpR/yVE6hsiniVP5WRo21o4rFddcLlXPzs6VL/Kj2OO7XJjNeOCgiE
            N9ymGG0jh81Hg4GIzBdljNvFbtHdhNuJyCdCwP0Vpi0hFYsJX1kd+uPg+DRB0AkB3iAw/n0mLwNo2n4Vcjr8cX3Fyav8OdjE
            xycQFcRI96I8Vw2Ow8uczaIRQDB5qXzaw3V7dJt5RdC3035JgTL+LKXByvIfnbevT8wlV/s8H3V0ueQUZTWQfia3vcNiH1Xh
            sdinJP7B3eWW4LO6gg2bj1VoX15kW6+vP68TlWt7PP11NeqrNjXA+qAdr8BgGcxFvXuULY+ysvtpaEt1tXl/EqVaJTpTccZ6
            ueQ6HG+bEugtMOcTBvaTpAw0kaRwiDGWaF6KlHCsMNVThhZu0dWmRuESKKcyb1k9gGBrW9t+UKdw3NgZbn7KbSvvnzStK9LC
            GxWKzP/3UKP7Uof21Bl1MqbnuFYhLWYF+AKmnn8xt+vovSuP/crRaazS27gIxQCeoPolBfHG3N+RfOW13pwhpZlUIIIhMjlp
            zuLWyUyNvja0LVy26YTrvBQkyGfBEhQrWJQV+6k1ewo8YZbWNOkQ8pYer3UU2BySuxv9pbUiLXRvN1u5ylgsBhoy18KO7hAF
            pzTkyYP4OfNLWleUSnQTrfs5IHXJTkrIzoaZS8VNMvTKwA8wruBMvKtW6A0Zkb2TuQwPV+EVHaa69cwSGog2eIkQCgyJt2ao
            KtoT+AFWWKGKDmLW1a31XC00Dscx0fPAIujBwem70agN1Mq44K5Yy/gdKISsZ5/fHMIK0bG4tqk1W6NL2+hV+Y7uTpvalTjs
            yDoYQ81h9saHTD1cF6Uj2Lboyyw2YkUsVhzQ2a5w0h1IkXNydmXGS/LHKU7eOx8QiQ5hCjvRN6qwlliW7to5dU32AFysolKB
            gqXrhy5HRQUux9M/3UubHo5hAsxS9dJN+7s7e7X3WWhJ8sQTCp84WuRxiTm0DM9CCpzlEpXrNM91itbxASMl+kYvCuObOUBr
            2pRLouy48bkEa+md/Au2FV5h4kzxgZUmI1mEUyPtgaCKZ3pihkmFq2kXQxa1jlGU8VgvKam42anRP/YtGamU57ITR4rt2dAH
            UhwoGh3lWAim0Cam7/NUREmfOs8TjYt3Q62t6dL1cjT1hPhi+USdOU6JHof8Y9umdxfutRlXn0UzN6VGIt7DoOe+DXAOZw3k
            xdMTtpN437GFSbpviPnBF9XlfZjeJMV4keW8+VuHDfaxmD0jGwR5OQFRb9ysPLnVc9n6wC97mhzlVIS0ciMz964aPLNxi4yL
            lsK6aOaF2ab/C3o08gnqR7XfBxRFhjGRPMDfwAkJfLrzjhmjiQD8A58UBbWydYpczcgzyv87qkFTi6zwncEyZ6Wjq8TME4VL
            4PEeo/IMZgSPKn+wwdgEVaDjkwGtytBFItoOWT2QhdQb0rtIxhfgb/EP7P46R+2quHVBZbWYnXU3s9b2R3z5Tgn+HFClGB9g
            zjYeMHN38eg7AHZifLMP/3WwvOhsGD1icNQlvzVwJ4NZ/J/4AiBr17lgEepH1w37/WdzSqM2r8gZjoEr+iAZoJ+KnCz8dekL
            YYUJ++t2UtXILLaX2WT6mcCbOH3szNXSlP5RzwJaOXYoXCsctQzDoN6EjEB3rbPECKG+g4bHWosLIpuAItzZy9CeQaXn1Ciw
            0UnLtOw5dQMpCsUHIMTILe9TEp56lHYE1eisVKHKNi/coSDbNGQWyTesTUAKqjMXOHNcUAtnWMa3476RRPVaZdn+oU8riGtL
            u6/JNNTOKSYI3I0I5oSu3nchVnu4HeovVYV8+f2hyU8rvjStT+mdN0DmrqEs/Cy95khmFF42RYorhZVLPIqKi+Qzk8Y2NbFu
            65xqMRICRSQ7mjbyhUxkbmMDuNHPlsCjqdmqVQbUehcAW2MDExGEjeb2kPybPhT3TM2DecHATgUQwkTjExkXaSJ3FEJJjJ5P
            157VxfC1J0xijouqoSAPsxDBjhZPpcVz8sJM+n3QeyTJaH8lAzsnQxXJkWIZA9tAsrr6odawE5kFXFf5dOuxWrE2vmSn4rI0
            28zk8zrzVcvn0/rVnUk5BUTEoD/XUSrXdJU0AePRFHcbM+zjaKyiRmo0+7Gqnhu4PpXI9k4m2da5srzcsAeNZCsQ2axbkEW+
            oM24pj4bvfzqibCEt1CbfdAN42nkppWO4+BuyZLGsW38tsBxMcNq3cYeTEVuFbR50mRq+J/tqqlkvfvJbLonHTXa2Pd4gyZA
            ozZ5C9Pt8hiil5eVRMSTX33oMrJC/LDIn6OvYgv45UFHIqd1otnXacqvcEAG8mqaKTc/xjgzaGZ1MTg/bNR8w6L6I853TwfY
            lbauzJ8vNtcbKsAitPi9SqwrwZy2AbCOmtsPCvztctypsIkIi6wfKutdmRJkQrDqQUWgvyjMPTqlNojD5k5/RLDo40m3sMYe
            DzyNR5mfYTcWf1DKzewe3rrv1v0DCYNUYaMUEvaweN6yUnsANX0e8k6o3cBkXmFHvstZBDx6QWcKVh5rO5z0I5FtZDyxUfVH
            MK9gQUULCuF6O9XF4DMoHTpsbXDsL6D/oaVfIzrYzl6hCv7rOYN3LOBOHpn15lqZJ24FXQkMe+QJdIie+62XtgYR+pdb4ShL
            BwsqND8ZPqFZTniZ5CxfQrf1PDAdMzVb2NCplWWiHbM6loJK0CXAMzraMhzcf1xpgd41OHt2dn8+Aj0dy+5wlJK08ajTnzTN
            7Zr8L/osBT5r1fQBRxbzsSlx7b8KKOsqTW8/69kOjZRzsl8pC8h8/WqvgEMTowqVRp+YCVRPoKdngcTVIhlbLkML5bcC5II0
            u1MGb1wi6QomrtsdHiYxlcr3lpijss8ZKzFAaHCFiI2d7/YHFBg1gaCyJFajq8jMZ46/7AAAAAAAAAAAAAAAAAAABwwYHyUp
            Xy0zhNfYZqbWwRsZuM9r77GDCNxEfvJPsPcMoLcQonZM441qkQgDZ4GVr0MNU6fW5QzMx3gNEe9E+c5QE4QNBA==
            """;

        /// <summary>SLH-DSA SHA2_128s public key (35 bytes).</summary>
        public const string SlhPublicKey = """
            ASEBTczfl2pG9+ahNzjdZa2JKHs6aocJRBFyzYoe9xueW3Y=
            """;

        /// <summary>SLH-DSA SHA2_128s signature of <see cref="SignedMessage"/> under <see cref="SignContext"/> (7859 bytes).</summary>
        public const string SlhSignature = """
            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
            xO2QeM/KFppbPz0=
            """;
    }
}
