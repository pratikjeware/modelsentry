/*
  Code carried by Keras model configurations (config.json or an HDF5 attribute).
*/

rule Keras_Lambda_Bytecode
{
  meta:
    author = "Pratik Jeware"
    description = "Keras configuration carries marshalled Python bytecode"
    severity = "high"
    reference = "https://keras.io/api/layers/core_layers/lambda/"
  strings:
    $keras3 = /"class_name"\s{0,4}:\s{0,4}"__lambda__"/
    $legacy = /"(function|output_shape|mask)_type"\s{0,4}:\s{0,4}"lambda"/
  condition:
    any of them
}
