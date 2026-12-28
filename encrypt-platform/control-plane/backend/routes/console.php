<?php

use Illuminate\Support\Facades\Schedule;

Schedule::command('encrypt:prune-challenges')->daily();
