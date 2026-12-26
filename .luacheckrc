-- The rules of Rspamd
codes = true
std = 'min'
max_line_length = 140

globals = {
  'confighelp',
  'rspamd_config',
  'rspamd_paths',
  'loadstring',
}

ignore = {
  '212', -- unused argument
  '311', -- value assigned to variable X is unused
}

files['custom-*/test'] = {
  globals = { 'setfenv', 'getfenv' },
  ignore = { '142', '143', '631' }, -- long lines
}
