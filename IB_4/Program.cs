using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Lab4_Hash_HMAC_PBKDF2
{
    class Program
    {
        // Исходный код зачётной книжки
        private const string D = "2245221245103108";

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("╔══════════════════════════════════════════════════════════════════════════════════╗");
            Console.WriteLine("║     Лабораторная работа №4: Хэш, HMAC и хранение паролей (PBKDF2)               ║");
            Console.WriteLine("╚══════════════════════════════════════════════════════════════════════════════════╝");
            Console.ResetColor();
            Console.WriteLine();

            // === ВЫЧИСЛЕНИЕ ПАРАМЕТРОВ ВАРИАНТА ===
            int LAST2 = GetLastDigits(D, 2);
            string LAST4_str = GetLastDigitsString(D, 4);
            int LAST4 = int.Parse(LAST4_str);
            int SUM = D.Sum(c => char.IsDigit(c) ? c - '0' : 0);
            int SEED = LAST4;

            int LEN = 80 + (LAST2 % 41);           // 80..120 символов
            int SALT_LEN = 8 + (LAST2 % 9);        // 8..16 байт
            int ITER = 50000 + (SUM % 10) * 10000; // 50000..140000 итераций
            int MSG_AMOUNT = 1000 + (SEED % 9000); // сумма перевода

            // Вывод параметров
            PrintParameters(D, LAST2, LAST4_str, SUM, SEED, LEN, SALT_LEN, ITER, MSG_AMOUNT);

            // === ЧАСТЬ 1: Целостность файла (SHA-256) ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 1: Целостность файла (SHA-256)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            string fileName = $"file_{LAST4_str}.txt";
            string fileContent = GenerateFileContent(D, LEN);
            File.WriteAllText(fileName, fileContent, Encoding.ASCII);

            Console.WriteLine($"Создан файл: {fileName}");
            Console.WriteLine($"Содержимое файла ({fileContent.Length} символов):");
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine(fileContent);
            Console.ResetColor();

            // Вычисляем хэш исходного файла
            string hashOriginal = ComputeFileSha256(fileName);
            Console.WriteLine($"\nSHA-256 хэш исходного файла: {hashOriginal}");

            // Изменяем один символ в файле
            ModifyFile(fileName);
            string hashModified = ComputeFileSha256(fileName);
            Console.WriteLine($"SHA-256 хэш изменённого файла: {hashModified}");
            Console.WriteLine($"Хэши различаются: {(hashOriginal != hashModified ? "ДА ✓" : "НЕТ")}");
            Console.WriteLine();

            // Восстанавливаем исходный файл для следующих частей
            File.WriteAllText(fileName, fileContent, Encoding.ASCII);

            // === ЧАСТЬ 2: Почему "хэш рядом с сообщением" не защищает ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 2: Почему «хэш рядом с сообщением» не защищает от подмены");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            string originalMessage = $"TRANSFER {MSG_AMOUNT} TO ACCOUNT {LAST4_str}";
            string originalHash = ComputeSha256Hash(originalMessage);

            Console.WriteLine($"Оригинальное сообщение M: {originalMessage}");
            Console.WriteLine($"SHA-256(M): {originalHash}");
            Console.WriteLine();

            // Атака: изменение суммы перевода
            string modifiedMessage = $"TRANSFER {MSG_AMOUNT + 1} TO ACCOUNT {LAST4_str}";
            string modifiedHash = ComputeSha256Hash(modifiedMessage);

            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("⚠ АТАКА ЗЛОУМЫШЛЕННИКА:");
            Console.ResetColor();
            Console.WriteLine($"Подменённое сообщение M': {modifiedMessage}");
            Console.WriteLine($"SHA-256(M'): {modifiedHash}");
            Console.WriteLine();

            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("ВЫВОД: Получатель, имея только (M, H), не может отличить оригинал от подмены,");
            Console.WriteLine("так как атакующий может просто заменить и сообщение, и хэш на новые.");
            Console.WriteLine("Получатель не знает, какое значение хэша является «правильным».");
            Console.ResetColor();
            Console.WriteLine();

            // === ЧАСТЬ 3: HMAC-SHA-256 (защита от подмены) ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 3: HMAC-SHA-256 (защита от подмены)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            // Генерация секретного ключа
            byte[] hmacKey = GenerateRandomBytes(16);
            string keyPreview = BitConverter.ToString(hmacKey.Take(4).ToArray()).Replace("-", "");

            Console.WriteLine($"Секретный ключ KEY (первые 4 байта в hex): {keyPreview}...");

            // Вычисление HMAC для оригинального сообщения
            string originalTag = ComputeHmacSha256(hmacKey, originalMessage);
            Console.WriteLine($"\nОригинальное сообщение M: {originalMessage}");
            Console.WriteLine($"HMAC-SHA-256(KEY, M): {originalTag}");

            // Проверка подлинности
            bool isValidOriginal = VerifyHmac(hmacKey, originalMessage, originalTag);
            Console.WriteLine($"\nПроверка оригинального сообщения: {(isValidOriginal ? "✓ ПОДЛИННО" : "✗ НЕДОСТОВЕРНО")}");

            // Атака: подмена сообщения со старым тегом
            bool isValidModified = VerifyHmac(hmacKey, modifiedMessage, originalTag);
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"\n⚠ АТАКА: подменённое сообщение со старым TAG");
            Console.ResetColor();
            Console.WriteLine($"Подменённое сообщение M': {modifiedMessage}");
            Console.WriteLine($"Проверка со старым TAG: {(isValidModified ? "✓ ПОДЛИННО" : "✗ НЕДОСТОВЕРНО")}");

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n✓ ВЫВОД: HMAC с секретным ключом защищает от подмены,");
            Console.WriteLine("  так как атакующий не может вычислить правильный TAG без знания KEY.");
            Console.ResetColor();
            Console.WriteLine();

            // === ЧАСТЬ 4: Хранение паролей (PBKDF2 + salt) ===
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Часть 4: Хранение паролей (PBKDF2 + salt)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");

            DemonstratePbkdf2PasswordStorage(SALT_LEN, ITER);


            Console.WriteLine("\n" + new string('═', 80));
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("Программа завершена. Нажмите любую клавишу для выхода...");
            Console.ResetColor();
            Console.ReadKey();
        }

        #region Вспомогательные функции для вычисления параметров

        static int GetLastDigits(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return int.Parse(digits.PadLeft(count, '0'));
            return int.Parse(digits.Substring(digits.Length - count));
        }

        static string GetLastDigitsString(string number, int count)
        {
            string digits = new string(number.Where(char.IsDigit).ToArray());
            if (digits.Length < count)
                return digits.PadLeft(count, '0');
            return digits.Substring(digits.Length - count);
        }

        static void PrintParameters(string D, int LAST2, string LAST4_str, int SUM, int SEED,
                                     int LEN, int SALT_LEN, int ITER, int MSG_AMOUNT)
        {
            Console.ForegroundColor = ConsoleColor.Magenta;
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.WriteLine("Параметры варианта (на основе кода зачётной книжки)");
            Console.WriteLine("═══════════════════════════════════════════════════════════════════════════════════");
            Console.ResetColor();
            Console.WriteLine($"Код зачётной книжки (D):     {D}");
            Console.WriteLine($"LAST2 (последние 2 цифры):    {LAST2}");
            Console.WriteLine($"LAST4 (последние 4 цифры):    {LAST4_str}");
            Console.WriteLine($"SUM (сумма всех цифр):        {SUM}");
            Console.WriteLine($"SEED (число LAST4):           {SEED}");
            Console.WriteLine();
            Console.WriteLine($"LEN (длина сообщения):        {LEN} символов (80 + {LAST2} mod 41)");
            Console.WriteLine($"SALT_LEN (длина соли):        {SALT_LEN} байт (8 + {LAST2} mod 9)");
            Console.WriteLine($"ITER (итераций PBKDF2):       {ITER} (50000 + {SUM % 10} * 10000)");
            Console.WriteLine($"MSG_AMOUNT (сумма перевода):  {MSG_AMOUNT}");
            Console.WriteLine();
        }

        #endregion

        #region Генерация файла и SHA-256

        static string GenerateFileContent(string code, int len)
        {
            var sb = new StringBuilder();
            sb.AppendLine($"Variant: {code}");

            string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ,.!?;:";
            var random = new Random();

            while (sb.Length < len)
            {
                sb.Append(chars[random.Next(chars.Length)]);
            }

            return sb.ToString().Substring(0, Math.Min(len, sb.Length));
        }

        static string ComputeFileSha256(string filePath)
        {
            using (var sha256 = SHA256.Create())
            {
                byte[] fileBytes = File.ReadAllBytes(filePath);
                byte[] hashBytes = sha256.ComputeHash(fileBytes);
                return BitConverter.ToString(hashBytes).Replace("-", "").ToLower();
            }
        }

        static void ModifyFile(string filePath)
        {
            string content = File.ReadAllText(filePath, Encoding.ASCII);
            if (content.Length > 10)
            {
                char[] chars = content.ToCharArray();
                // Изменяем символ на позиции 10
                chars[10] = chars[10] == 'A' ? 'B' : 'A';
                File.WriteAllText(filePath, new string(chars), Encoding.ASCII);
            }
        }

        static string ComputeSha256Hash(string text)
        {
            using (var sha256 = SHA256.Create())
            {
                byte[] bytes = Encoding.ASCII.GetBytes(text);
                byte[] hash = sha256.ComputeHash(bytes);
                return BitConverter.ToString(hash).Replace("-", "").ToLower();
            }
        }

        #endregion

        #region HMAC функции

        static byte[] GenerateRandomBytes(int length)
        {
            using (var rng = RandomNumberGenerator.Create())
            {
                byte[] bytes = new byte[length];
                rng.GetBytes(bytes);
                return bytes;
            }
        }

        static string ComputeHmacSha256(byte[] key, string message)
        {
            using (var hmac = new HMACSHA256(key))
            {
                byte[] messageBytes = Encoding.ASCII.GetBytes(message);
                byte[] hash = hmac.ComputeHash(messageBytes);
                return BitConverter.ToString(hash).Replace("-", "").ToLower();
            }
        }

        static bool VerifyHmac(byte[] key, string message, string tag)
        {
            string computedTag = ComputeHmacSha256(key, message);
            return FixedTimeEquals(computedTag, tag);
        }

        // Реализация безопасного сравнения строк (защита от timing-атак)
        static bool FixedTimeEquals(string str1, string str2)
        {
            if (str1.Length != str2.Length)
                return false;

            int result = 0;
            for (int i = 0; i < str1.Length; i++)
            {
                result |= str1[i] ^ str2[i];
            }
            return result == 0;
        }

        #endregion

        #region PBKDF2 функции

        static void DemonstratePbkdf2PasswordStorage(int saltLen, int iterations)
        {
            // Генерация соли
            byte[] salt = GenerateRandomBytes(saltLen);
            string saltHex = BitConverter.ToString(salt).Replace("-", "");

            Console.WriteLine($"Сгенерирована соль (SALT) длиной {saltLen} байт: {saltHex}");
            Console.WriteLine($"Количество итераций PBKDF2: {iterations}");
            Console.WriteLine();

            // Запрос пароля
            Console.Write("Введите пароль (минимум 8 символов): ");
            string password = ReadPassword();
            Console.WriteLine();

            while (password.Length < 8)
            {
                Console.Write("Пароль слишком короткий! Введите минимум 8 символов: ");
                password = ReadPassword();
                Console.WriteLine();
            }

            // Вычисление производного ключа
            byte[] dk = Pbkdf2DeriveKey(password, salt, iterations, 32); // 32 байта = 256 бит
            string dkHex = BitConverter.ToString(dk).Replace("-", "");

            // Сохранение записи пользователя в текстовом формате (без JSON)
            string recordFile = $"user_record_{saltLen}.txt";
            string userRecord = $"iterations={iterations}\nsalt={saltHex}\ndk={dkHex}";
            File.WriteAllText(recordFile, userRecord);

            Console.WriteLine($"\nЗапись пользователя сохранена в файл: {recordFile}");
            Console.WriteLine($"Содержимое записи (пароль НЕ хранится):");
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine(userRecord);
            Console.ResetColor();

            // Проверка пароля
            Console.WriteLine("\n═══════════════════════════════════════════════════════════════");
            Console.WriteLine("Проверка пароля:");
            Console.WriteLine("═══════════════════════════════════════════════════════════════");

            // Успешная проверка
            Console.Write("Введите пароль для проверки (правильный): ");
            string correctPassword = ReadPassword();
            Console.WriteLine();

            bool isValid = VerifyPbkdf2Password(correctPassword, salt, iterations, dk);
            Console.WriteLine($"Результат проверки: {(isValid ? "✓ ПАРОЛЬ ВЕРНЫЙ" : "✗ ПАРОЛЬ НЕВЕРНЫЙ")}");

            // Неуспешная проверка
            Console.Write("\nВведите пароль для проверки (неправильный): ");
            string wrongPassword = ReadPassword();
            Console.WriteLine();

            bool isInvalid = VerifyPbkdf2Password(wrongPassword, salt, iterations, dk);
            Console.WriteLine($"Результат проверки: {(isInvalid ? "✓ ПАРОЛЬ ВЕРНЫЙ" : "✗ ПАРОЛЬ НЕВЕРНЫЙ")}");

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n✓ ВЫВОД: PBKDF2 с солью обеспечивает безопасное хранение паролей,");
            Console.WriteLine("  так как даже при утечке базы данных злоумышленнику потребуется");
            Console.WriteLine("  огромное время для перебора паролей из-за большого числа итераций.");
            Console.ResetColor();
        }

        static byte[] Pbkdf2DeriveKey(string password, byte[] salt, int iterations, int keyLength)
        {
            using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
            {
                return pbkdf2.GetBytes(keyLength);
            }
        }

        static bool VerifyPbkdf2Password(string password, byte[] salt, int iterations, byte[] expectedDk)
        {
            byte[] computedDk = Pbkdf2DeriveKey(password, salt, iterations, expectedDk.Length);
            return FixedTimeEqualsBytes(computedDk, expectedDk);
        }

        // Реализация безопасного сравнения для байтовых массивов
        static bool FixedTimeEqualsBytes(byte[] a, byte[] b)
        {
            if (a.Length != b.Length)
                return false;

            int result = 0;
            for (int i = 0; i < a.Length; i++)
            {
                result |= a[i] ^ b[i];
            }
            return result == 0;
        }

        static string ReadPassword()
        {
            string password = "";
            ConsoleKeyInfo key;

            do
            {
                key = Console.ReadKey(true);

                if (key.Key != ConsoleKey.Backspace && key.Key != ConsoleKey.Enter)
                {
                    password += key.KeyChar;
                    Console.Write("*");
                }
                else if (key.Key == ConsoleKey.Backspace && password.Length > 0)
                {
                    password = password.Substring(0, password.Length - 1);
                    Console.Write("\b \b");
                }
            }
            while (key.Key != ConsoleKey.Enter);

            return password;
        }

        #endregion

 
    }
}