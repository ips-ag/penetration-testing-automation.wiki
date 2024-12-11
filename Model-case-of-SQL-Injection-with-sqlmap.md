## The case

Not exactly black box or even gray box testing in this case, given our knowledge of the code, but enough as a POC for sqlmap. The code knowledge and changes allowed verification of results and test of a vulnerability fix.


### Vulnerability

One of API's in customer's project was known to have an SQL injection vulnerability. It had been detected before any issues occurred and manually tested and fixed. Simple web service with REST API loading data from Azure Cosmos DB.

The code (altered for publication here) looked  like this:

```csharp
public async Task<SampleDataModel> GetData(string id)
{
    var queryDefinition = new QueryDefinition($"SELECT * FROM c WHERE c.id = '{id}'");

    var container = await _Container.GetValue();
    var result = (await ExecuteQuery<SampleDataModel>(container, queryDefinition));
    
    if (result == null) return SampleDataModel.None;
    return SampleDataModel.Some(result.FirstOrDefault());
}
```

Notice the QueryDefinition creation. There, in the query itself is our issue. The value of "id" can contain many dangerous things. As proved by a simple attack that returns all documents from Cosmos container. Obviously only the first was returned by the method, given the use of "FirstOrDefault".

```
http://localhost:7071/api/v1/data/550e8400-e29b-41d4-a716-446655440001' OR 1=1 OR c.id='123123
```

### Fix

Using ["Parameterized queries in Azure Cosmos DB for NoSQL"](https://learn.microsoft.com/en-us/azure/cosmos-db/nosql/query/parameterized-queries) fixes this. The implementation has escaping and all sorts of injection prevention.

```csharp
public async Task<SampleDataModel> GetData(string id)
{
    var queryDefinition = new QueryDefinition($"SELECT * FROM c WHERE c.id = @id")
                                .WithParameter(name: "@id", value: id);

    var container = await _Container.GetValue();
    var result = (await ExecuteQuery<SampleDataModel>(container, queryDefinition));
    
    if (result == null) return SampleDataModel.None;
    return SampleDataModel.Some(result.FirstOrDefault());
}
```

## The tool: sql map

<img src="https://upload.wikimedia.org/wikipedia/commons/4/4f/Sqlmap_logo.png" height="50">

homepage: [https://sqlmap.org/](https://sqlmap.org/)

* Seen it described as ["with steep learning curve"](https://monovm.com/blog/best-sqli-detection-tools/#Here-are-the-9-Best-SQL-Injection-(SQLi)-Detection-Tools-for-2024:) but it's quite fine
  * it has tons of options and possibilities not used in this test
* Used zip package and ran it with Python on Windows

## Execution

### Parameters

It's a command line tool, so it's necessary to get familiar with its parameters. Although it has a *--wizard* switch which guides the user through specifying basic test options.

```bash
python.exe .\sqlmap.py -u 'http://localhost:7071/api/v1/data/7fb5a125-e21f-4c81-b6f9-58836b782364*' --beep --flush-session --method GET
```

* `--beep` : absolutely crucial parameter. When there's a console prompt, it beeps. No time wasted when process waits for user and user is doing something else in a different window.
* `-u` or `--url`: target address. If it doesn't contain query parameters which the program could automatically use try as vulnerabilities, user needs to provide an asterisk ("*") in places where the injection could be made. In our example it's the end of the address where our endpoint accepts document ID.
* `--flush-session`: also very important parameter. Sqlmap uses sessions, meaning that a next run of the application against the same address uses previously generated results. Not flushing the session in our example resulted in false positive or negative results when the code was changed between test runs. The flush parameter ensures the test runs fresh.
* `--method`: which REST method to use. In our case it's GET. No need to waste time trying also POST knowing the code in advance...

## Run and result
 
Depending on parameters like --risk and --level (see [official documentation](https://github.com/sqlmapproject/sqlmap/wiki/usage)) it may run from a minute to hours. Our example case runs for about two minutes.

### New fixed code - no vulnerabilities

![No issue](https://github.com/user-attachments/assets/87ee3e74-f9fa-443d-96ff-34cc2f1cb2bb)

### Old bad code - injection vulnerability

![issue](https://github.com/user-attachments/assets/37d31936-bb9a-4ab6-8de1-6dd3f008b614)


### Log file

When specifying parameter `--output` with value pointing into a dictionary, sqlmap saves the session and other info there, inludint a log of vulnerabilities. In our case the log contents are:

```
sqlmap identified the following injection point(s) with a total of 78 HTTP(s) requests:
---
Parameter: #1* (URI)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: http://localhost:7071/api/v1/data/7fb5a125-e21f-4c81-b6f9-58836b782364' AND 3203=3203 AND 'buhZ'='buhZ
---
```




