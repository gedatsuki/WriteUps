# Second-Order SQL Injection in User Donation History (`donations.php`)

## Lab Description
Kindred Fund was built by a small team over two weekends for a hackathon. While user input is parameterised when initially stored in the database, the application takes a shortcut when retrieving that stored data on the way back out. The objective is to identify and exploit this flaw to extract sensitive information from the backend database.

## Summary
The Kindred Fund web application suffers from a second-order SQL injection vulnerability in its donation history page (`donations.php`). Although the registration form (`register.php`) safely stores user-provided usernames in the database, the donation history page later retrieves the stored username and embeds it directly into an unparameterised database query. Because of this, an attacker can register an account with a crafted SQL payload as their username and trigger arbitrary database queries whenever they view their donations. This flaw allows an unauthenticated user to register a malicious account and extract sensitive internal database tables, configuration values, and the challenge flag.

## Background
Second-order SQL injection occurs when user-supplied input is safely sanitised or parameterised upon initial entry into a database, but is later retrieved and concatenated directly into a separate SQL query without proper parameterisation or escaping. Developers often assume that data already residing inside their own database is safe and trusted, leading them to bypass standard query-building safeguards when reading it back. In Kindred Fund, the `username` field is stored safely during registration on `register.php`, but `donations.php` subsequently reads that stored `username` from the session or user record and interpolates it directly into a `SELECT` statement, allowing injected SQL syntax to execute on retrieval.

## Technical Details & Evidence

I started by testing the login functionality on `login.php` to see if the authentication query was vulnerable to standard first-order SQL injection. I submitted a basic boolean-based payload in the `Username` field:

```sql
' OR 1=1 -- -
```

![Testing login form for first-order SQL injection](../images/b1.png)

The application returned `Incorrect username or password.`, confirming that the login query was parameterised and not directly injectable.

Next, I explored the account registration and donation workflows to understand how user data is stored and displayed. I registered a baseline test account (`test`) on `register.php` and observed how the application handled normal user data across the site.

![Registering a baseline user account on register.php](../images/b2.png)

After logging in and making a test donation, I navigated to `donations.php`, where the **My giving history** table displayed my donation `AMOUNT`, `MESSAGE`, and `DATE`, along with a greeting referencing my display name.

![Baseline giving history page on donations.php](../images/b3.png)

Suspecting that the stored `username` might be concatenated directly into the backend query that fetches donation records on `donations.php`, I tested for second-order SQL injection by registering a new account (`newtest2`) with a `UNION SELECT` payload in the `Username` field to determine the number of columns in the query:

```sql
test2' UNION SELECT NULL -- - 
```

![Registering an account with a single-column UNION payload](../images/b4.png)

When I logged in and visited `donations.php`, the application threw a verbose PHP `PDOException` error (`SQLSTATE[21000]: Cardinality violation: 1222 The used SELECT statements have a different number of columns in /var/www/html/donations.php:8`). This confirmed that the stored `username` was being interpolated directly into a `SELECT` query on `donations.php` and revealed that the injected query required a different number of columns.

![Verbose PDOException cardinality error on donations.php](../images/b5.png)

To identify the exact column count and see which columns were rendered on the page, I registered another account (`reflected`) with a three-column `UNION SELECT` payload in the `Username` field:

```sql
reflected' UNION SELECT 1,2,3 -- -
```

![Registering an account with a three-column UNION payload](../images/b6.png)

Upon loading `donations.php`, the error disappeared and a synthetic row appeared in the **My giving history** table displaying `£1.00` under `AMOUNT`, `2` under `MESSAGE`, and `1 Jan 1970, 00:00` under `DATE`. This confirmed that the underlying query selects three columns and that the second column (`MESSAGE`) reflects arbitrary text output cleanly.

![Three-column UNION SELECT output reflected in donations table](../images/b7.png)

With a working three-column injection point established, I enumerated the database tables by registering an account (`table`) with a payload querying `information_schema.tables` in the second column position:

```sql
table' UNION SELECT 1, GROUP_CONCAT(table_name), 3 FROM information_schema.tables -- -
```

![Registering an account to enumerate database tables](../images/b8.png)

Viewing `donations.php` returned a comma-separated list of all tables in the `MESSAGE` column, which I copied into a text editor to inspect. Alongside standard system tables, the output revealed three application tables: `config`, `donations`, and `users`.

![Enumerated database table names displayed in donations.php and Mousepad](../images/b9.png)

Targeting the `config` table as the most likely location for sensitive application settings and the flag, I registered an account (`config`) to retrieve its column names from `information_schema.columns`:

```sql
config' UNION SELECT 1,GROUP_CONCAT(column_name),3 FROM information_schema.columns WHERE table_name='config' -- -
```

![Registering an account to enumerate columns in the config table](../images/b10.png)

Loading `donations.php` revealed that the `config` table contained two columns: `name` and `value`.

![Enumerated column names for the config table](../images/b11.png)

Finally, I registered an account (`value`) with a payload to extract all key-value pairs from the `config` table:

```sql
value' UNION SELECT 1, GROUP_CONCAT(name,value),2 FROM config-- -
```

![Registering an account to dump the config table](../images/b12.png)

Navigating to `donations.php` displayed the contents of the `config` table in the `MESSAGE` field, including `charity_regUK-CH-10041872`, `contact_emailhello@kindredfund.org`, `founding_year2023`, and the challenge flag (`site_flagWEBVERSE{...}`, redacted in the screenshot).

![Extracted configuration values and redacted flag on donations.php](../images/b13.png)

This confirmed that the stored `username` value was unsafely concatenated into the SQL query on `donations.php`, allowing an attacker to execute arbitrary `UNION`-based queries and extract sensitive data from the `config` table.

## Impact

### Proven in this lab
* **Arbitrary Database Read Access:** Any user able to register an account on `register.php` can inject arbitrary `UNION SELECT` queries via the `username` field, which execute when `donations.php` loads their donation history.
* **Database Schema Disclosure:** Full enumeration of all database tables (`config`, `donations`, `users`) and column structures (`name`, `value`) via `information_schema` was achieved.
* **Sensitive Configuration & Flag Extraction:** Complete contents of the `config` table—including internal charity metadata (`charity_reg`, `contact_email`, `founding_year`) and the protected `site_flag` secret—were extracted in plaintext.
* **Source Path & Query Structure Disclosure:** Verbose `PDOException` error messages on `donations.php` leaked the server filesystem path (`/var/www/html/donations.php`), line number (`8`), database driver (`PDO` / MySQL-compatible SQL dialect), and partial query structure (`SELECT amount, ...`).

## Remediation Advice

1. **Use Parameterised Queries (Prepared Statements) for All Database Operations (Root Cause Fix):** Update the database query logic in `donations.php` (and across the entire application) to use parameterised queries with bound parameters rather than string concatenation or interpolation. Every database query must treat retrieved database values—such as a stored `username`—as untrusted data, regardless of whether they were already parameterised when originally inserted into the database.
2. **Disable Verbose Database Error Messages in Production:** Configure PHP and PDO error handling so that raw `PDOException` details, SQL states, file paths, and stack traces are logged securely on the server rather than rendered in HTTP responses. Display only generic error messages to end users. *(Note: This is a supplementary defence-in-depth control and must not be implemented in isolation as a substitute for parameterised queries.)*
3. **Enforce Strict Input Validation on Registration Fields:** Apply allowlist validation on `register.php` to restrict the `username` field to expected characters (such as alphanumeric characters and underscores) and enforce appropriate length limits. *(Note: Input validation is a supplementary layer and does not replace parameterised queries.)*
4. **Apply the Principle of Least Privilege to the Database User:** Ensure the web application connects to the database using an account that only has read/write permissions on the specific application tables it needs, restricting access to sensitive system metadata tables where possible. *(Note: This is a defence-in-depth measure and must be paired with the root-cause fix.)*