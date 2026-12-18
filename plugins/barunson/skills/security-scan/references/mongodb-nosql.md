# MongoDB and NoSQL

## Operator injection

MongoDB filters are objects, so a request body that is an object becomes a query operator.
Sending `{"email": "a@b.c", "password": {"$ne": null}}` to the code below logs in as anyone.

```js
// BAD: request object used as the filter
const user = await User.findOne({ email: req.body.email, password: req.body.password });
const user = await User.findOne(req.body);
// GOOD: force the type, compare the hash in code
const email = String(req.body.email);
const user = await User.findOne({ email });
if (!user || !(await bcrypt.compare(String(req.body.password), user.passwordHash))) return res.status(401).end();
```

- Query strings, by Express version (check `express` in `package.json` / the lockfile):
  - **Express 4** (default `extended` parser, `qs`): `?id[$ne]=1` arrives as `{ id: { $ne: '1' } }`,
    so nested operators work on any field.
  - **Express 5** (default `simple` parser, `querystring`): nested keys are not parsed, so
    `?id[$ne]=1` becomes the plain key `"id[$ne]"`. **But the request object can still carry
    top-level `$` keys**: `?$where=this.status=="활성"` arrives as `{ $where: '…' }`, and passed as
    the whole filter it runs JavaScript in the database (MongoDB 8 still accepts string
    `$where` unless server-side scripting is disabled). `?$comment=` is accepted too.
    Verified on Express 5.3 + MongoDB 8.0: `find(req.query)` returned every document for
    `?$where=true` and none for `?$where=false`.
  - So `find(req.query)`, `findOne(req.query)`, `countDocuments(req.query)` and the like are
    **Critical in every Express version**. Express 5 only lowers the bar from "any operator on
    any field" to "`$where` on the whole query", which is still database-side code execution.
    Never write "문제 아님" for these because of the query parser.
  - A filter built field by field (`{ status: String(req.query.status) }`) is safe in both versions.
  - `app.set('query parser', 'extended')` in Express 5 brings back the Express 4 behaviour.
- Validate with a schema (zod, joi, pydantic) so every filter value is a string/number, or use
  `mongoose.set('sanitizeFilter', true)` / `express-mongo-sanitize`.
- `$where`, `mapReduce`, `$function`, `$accumulator` with user input run JavaScript in the
  database: Critical.
- `new RegExp(req.query.q)` allows ReDoS and matches everything with `.*`: escape the input.
- Python: `collection.find(request.json)` and `find({"name": request.args.get(...)})` where the
  value may be a dict have the same problem.

## Mass assignment

```js
await User.updateOne({ _id: id }, { $set: req.body });     // BAD: attacker adds isAdmin, credits
await User.updateOne({ _id: id }, { $set: { name, phone } });   // GOOD: pick fields
```
Also `new Model(req.body)` and `Model.create(req.body)` when the schema has role, price,
ownership or status fields.

## Ownership

`findById(req.params.id)` with no owner condition lets any logged-in user read any document.
Put the owner in the filter: `findOne({ _id, userId: session.user.id })`. ObjectIds are not
secret: they are guessable enough and leak in URLs.

## Deployment (the classic MongoDB breach)

Thousands of databases have been wiped and held for ransom for exactly these reasons:

- Port 27017 published to every interface (`"27017:27017"` in docker-compose, `bindIp 0.0.0.0`).
  Publish only to localhost (`"127.0.0.1:27017:27017"`) or keep it on the internal Docker
  network with no `ports:` entry at all.
- Authentication off (`--noauth`, no `MONGO_INITDB_ROOT_USERNAME/PASSWORD`), or default
  credentials (`root/example`, `admin/admin`).
- The connection string with the password committed in source or in a tracked `.env`.
- The application connecting as root. Give the app a user limited to its own database.
- `mongo-express` or another admin UI exposed without a password.
- Atlas network access set to `0.0.0.0/0`.
- Backups (`mongodump` output, `.bson`, `.archive`) committed or left in a public folder.

An exposed port plus disabled auth is Critical even for a "test" server, because scanners find
open databases within hours.
