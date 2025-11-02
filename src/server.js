import express from 'express';
import bodyParser from 'body-parser';
//import { router as hashRouter } from './controllers/hashController.js';
import path from "path";
import { fileURLToPath } from "url";
import symmetricRouter from './controllers/symmetricController.js'; // <-- nuevo

const app = express();
app.use(bodyParser.json());
//app.use('/hash', hashRouter);
//app.use('/verify', hashRouter);
app.use('/crypto', symmetricRouter);    // /crypto/<alg>
app.use('/decrypt', symmetricRouter);   // /decrypt/<alg>
const _dirname=path.dirname(fileURLToPath(import.meta.url));
app.use(express.static(_dirname+"/public"));

const PORT = 3000;
app.listen(PORT, () => console.log(`Server running on ${PORT}`));
