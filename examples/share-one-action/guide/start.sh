# Source from the app root after activating its Python environment.
unset ONE_ACTION_HOME
ONE_ACTION_HOME=$(python ../guide/unpack.py \
  fb5f898d500c6092f9ef12545195c5af49a526261ed5e12ac86b0de531dca931) &&
export ONE_ACTION_HOME &&
export PYTHONPATH="$ONE_ACTION_HOME/kit${PYTHONPATH:+:$PYTHONPATH}" &&
echo "$ONE_ACTION_HOME"
