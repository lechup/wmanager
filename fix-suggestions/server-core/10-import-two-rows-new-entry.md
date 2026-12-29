# CSV import: two rows for the same new record or employee aren't refused; the second silently overwrites the first

- Severity: minor
- Confidence: confirmed
- Where: server/internal/records/imports.go:144 (`once`), the records' callback (~:208-275, `saveRecord`), the employees' callback (~:383-425, `saveEmployee`)

## What is wrong

The import refuses a file in which two rows match one entry ("refused when another row of the file did"), through `once(seen, id, line)`. `once` is called only on the path where a row matched an entry that already existed; a row that makes a new entry doesn't register the id it made:

```go
_, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, nil, now)   // the new id thrown away
switch {
case err != nil:
    return err
case rec.ID == "":
    done.Added++
```

and the same with `saveEmployee`. All rows run in one transaction, so the next row of the file with the same serial (or the same e-mail/account) finds the entry the earlier row just made, calls `once` for it for the first time, passes, and changes it.

## How it fails

A file with two rows of the new serial `ABC123`, the first with employee Anna and asset tag 17, the second (a copy-paste slip, or a spreadsheet joined from two sources) with employee Jan and asset tag 18. The import answers "1 added, 1 changed", the record ends as Jan's with tag 18, and the audit log shows a record made and changed in one import. The same for two rows of one new employee with different accounts: the account of the second row wins, with no word that the file contradicted itself, although a file whose two rows match an existing entry is refused with `match` on the second row's line.

## How to fix

In both callbacks keep what the save returns and register it:

```go
saved, changed, err := saveRecord(ctx, tx, accountID, companyID, rec, nil, now)
if err != nil {
    return err
}
if rec.ID == "" {                       // a new entry: a later row matching it is the file's mistake
    if err := once(seen, saved /* its id */, r.Line); err != nil {
        return err
    }
    done.Added++
    ...
```

(the first value of `saveRecord`/`saveEmployee` is the id, or the saved entry: use its id). The second row then fails with `bad("match")` on its own line and the whole import is rolled back, as for existing entries.

## How to test

In server/internal/records' import tests: a file of two rows with the same new serial and different asset tags → `ErrImport` with a row error `match` on line 3 (the second data row), no record stored, no audit entry. The same for employees: two rows with one new e-mail and different notes. And the unchanged case stays: one new row → added 1.
